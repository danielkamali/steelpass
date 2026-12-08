package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"

	"steelpass/internal/db"
	"steelpass/internal/trust"
	"steelpass/internal/users"
)

// Roots and directory (docs/protocol.md §4). The server stores what owners
// sign and checks it, but clients verify everything themselves from the
// genesis hash pinned in their key bundle.
func (a *App) trustRoutes(mux *http.ServeMux, l string) {
	early := authOpts{allowSetup: true, allowNotReady: true}
	bootstrapOwner := authOpts{allowNotReady: true, roles: []string{users.RoleOwner}}
	mux.HandleFunc("GET /api/roots", a.auth(l, early, a.listRoots))
	mux.HandleFunc("POST /api/roots/genesis", a.auth(l, bootstrapOwner, a.signGenesisRoot))
	// Before the org is ready only the founding owners exist, and they need
	// each other's keys to compare fingerprints and build root 1.
	mux.HandleFunc("GET /api/directory", a.auth(l, authOpts{allowNotReady: true}, a.directory))
	mux.HandleFunc("POST /api/directory/{id}/sign", a.auth(l, ownerRole, a.signDirectory))
}

type rootRow struct {
	Seq        int64             `json:"seq"`
	Statement  []byte            `json:"statement"`
	Signatures map[string][]byte `json:"signatures"`
	Complete   bool              `json:"complete"`
}

func loadRoots(ctx context.Context, q db.Q) ([]rootRow, error) {
	rows, err := q.QueryContext(ctx, "SELECT seq, statement, signatures, complete FROM roots ORDER BY seq")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []rootRow{}
	for rows.Next() {
		var r rootRow
		var sigs string
		if err := rows.Scan(&r.Seq, &r.Statement, &sigs, &r.Complete); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(sigs), &r.Signatures); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// headRoot returns the newest complete root.
func headRoot(ctx context.Context, q db.Q) (*trust.Root, []byte, error) {
	var st []byte
	err := q.QueryRowContext(ctx, "SELECT statement FROM roots WHERE complete = 1 ORDER BY seq DESC LIMIT 1").Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errNotReady
	}
	if err != nil {
		return nil, nil, err
	}
	r, err := trust.ParseRoot(st)
	if err != nil {
		return nil, nil, err
	}
	return r, trust.Hash(st), nil
}

func (a *App) listRoots(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	roots, err := loadRoots(r.Context(), a.DB)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"roots": roots})
}

func signPK(ctx context.Context, q db.Q, userID string) ([]byte, error) {
	var pk []byte
	err := q.QueryRowContext(ctx, "SELECT sign_pk FROM user_keys WHERE user_id = ?", userID).Scan(&pk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	return pk, err
}

// signGenesisRoot collects the founding owners' signatures on root 1. The
// first owner submits the statement; it must list exactly the active owners
// and their real signing keys. When every listed owner has signed, the
// organization becomes ready (docs/protocol.md §5.1).
func (a *App) signGenesisRoot(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Statement []byte `json:"statement"`
		Signature []byte `json:"signature"`
	}
	if err := decode(w, r, 16<<10, &in); err != nil {
		return err
	}
	ctx := r.Context()
	badStatement := fail(http.StatusBadRequest, "statement_invalid")
	var complete bool
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if ready, err := orgReady(ctx, tx); err != nil || ready {
			return errors.Join(err, errConflict)
		}
		root, err := trust.ParseRoot(in.Statement)
		if err != nil || root.Seq != 1 || !trust.Equal(root.Prev, trust.ZeroHash) || len(root.RecoveryPK) != 0 {
			return badStatement
		}
		owners, err := activeOwners(ctx, tx)
		if err != nil {
			return err
		}
		if len(owners) < 2 {
			return fail(http.StatusConflict, "second_owner_required")
		}
		if len(root.Owners) != len(owners) {
			return badStatement
		}
		for i, o := range root.Owners {
			if o.UserID != owners[i].UserID || !trust.Equal(o.SignPK, owners[i].SignPK) {
				return badStatement
			}
		}
		me := root.Owner(c.User.ID)
		if me == nil || !trust.Verify(me.SignPK, in.Statement, in.Signature) {
			return badStatement
		}
		existing, err := loadRoots(ctx, tx)
		if err != nil {
			return err
		}
		sigs := map[string][]byte{}
		if len(existing) > 0 {
			if !trust.Equal(existing[0].Statement, in.Statement) {
				return fail(http.StatusConflict, "statement_differs")
			}
			sigs = existing[0].Signatures
		}
		sigs[c.User.ID] = in.Signature
		complete = len(sigs) == len(root.Owners)
		sj, err := json.Marshal(sigs)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			_, err = tx.ExecContext(ctx, "INSERT INTO roots (seq, statement, signatures, hash, complete, created_at) VALUES (1,?,?,?,?,?)",
				in.Statement, string(sj), trust.Hash(in.Statement), complete, db.Unix(a.Now()))
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE roots SET signatures = ?, complete = ? WHERE seq = 1", string(sj), complete)
		}
		if err != nil {
			return err
		}
		if complete {
			if _, err := tx.ExecContext(ctx, "UPDATE org SET ready = 1 WHERE id = 1"); err != nil {
				return err
			}
		}
		return a.record(ctx, tx, r, c, "root.update", "root", "1", map[string]string{"signed": itoa(len(sigs)), "complete": boolStr(complete)})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]bool{"complete": complete})
}

// activeOwners lists active owners with their signing keys, sorted by ID
// (the order root statements use).
func activeOwners(ctx context.Context, q db.Q) ([]trust.Owner, error) {
	rows, err := q.QueryContext(ctx, `SELECT u.id, k.sign_pk FROM users u JOIN user_keys k ON k.user_id = u.id
		WHERE u.role = 'owner' AND u.status = 'active' ORDER BY u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []trust.Owner
	for rows.Next() {
		var o trust.Owner
		if err := rows.Scan(&o.UserID, &o.SignPK); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, rows.Err()
}

type dirRow struct {
	UserID    string `json:"userId"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	BoxPK     []byte `json:"boxPk"`
	SignPK    []byte `json:"signPk"`
	Statement []byte `json:"statement,omitempty"`
	SignerID  string `json:"signerId,omitempty"`
	Signature []byte `json:"signature,omitempty"`
	// Owners only, for people waiting for a signature:
	Founding  bool   `json:"founding,omitempty"`
	InviteMAC []byte `json:"inviteMac,omitempty"`
	SealedBK  []byte `json:"sealedBk,omitempty"`
}

// directory lists everyone's public keys and signed entries. Owners also see,
// for unsigned people, what they need to check the invite binding.
func (a *App) directory(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	rows, err := a.DB.QueryContext(r.Context(), `SELECT u.id, u.email, u.name, u.role, k.box_pk, k.sign_pk,
		d.statement, COALESCE(d.signer_id, ''), d.signature, d.invite_mac, COALESCE(i.is_bootstrap, 0), COALESCE(i.sealed_bk, '{}')
		FROM users u JOIN user_keys k ON k.user_id = u.id LEFT JOIN directory d ON d.user_id = u.id
		LEFT JOIN invites i ON i.id = d.invite_id
		WHERE u.status = 'active' ORDER BY u.name, u.email`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []dirRow{}
	isOwner := c.User.Role == users.RoleOwner
	for rows.Next() {
		var d dirRow
		var mac []byte
		var founding int
		var sealed string
		if err := rows.Scan(&d.UserID, &d.Email, &d.Name, &d.Role, &d.BoxPK, &d.SignPK, &d.Statement, &d.SignerID, &d.Signature,
			&mac, &founding, &sealed); err != nil {
			return err
		}
		if isOwner && d.Statement == nil {
			d.Founding, d.InviteMAC = founding == 1, mac
			var m map[string][]byte
			if json.Unmarshal([]byte(sealed), &m) == nil {
				d.SealedBK = m[c.User.ID]
			}
		}
		out = append(out, d)
	}
	return ok(w, map[string]any{"entries": out})
}

// signDirectory stores an owner's signature on a person's directory entry
// after checking that it states exactly the keys and email on file, under the
// current root.
func (a *App) signDirectory(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Statement []byte `json:"statement"`
		Signature []byte `json:"signature"`
	}
	if err := decode(w, r, 8<<10, &in); err != nil {
		return err
	}
	ctx, target := r.Context(), r.PathValue("id")
	bad := fail(http.StatusBadRequest, "statement_invalid")
	d, err := trust.ParseDirectory(in.Statement)
	if err != nil || d.UserID != target {
		return bad
	}
	return a.tx(r, func(tx *sql.Tx) error {
		u, err := users.Get(ctx, tx, target)
		if err != nil {
			return err
		}
		var box, sign []byte
		if err := tx.QueryRowContext(ctx, "SELECT box_pk, sign_pk FROM user_keys WHERE user_id = ?", target).Scan(&box, &sign); err != nil {
			return errNotFound
		}
		root, rootHash, err := headRoot(ctx, tx)
		if err != nil {
			return err
		}
		me := root.Owner(c.User.ID)
		if u.Status != users.StatusActive || d.Email != u.Email || !trust.Equal(d.BoxPK, box) || !trust.Equal(d.SignPK, sign) ||
			!trust.Equal(d.RootHash, rootHash) || me == nil || !trust.Verify(me.SignPK, in.Statement, in.Signature) {
			return bad
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO directory (user_id, statement, signer_id, signature, root_hash, signed_at) VALUES (?,?,?,?,?,?)
			ON CONFLICT(user_id) DO UPDATE SET statement = excluded.statement, signer_id = excluded.signer_id,
			signature = excluded.signature, root_hash = excluded.root_hash, signed_at = excluded.signed_at`,
			target, in.Statement, c.User.ID, in.Signature, rootHash, db.Unix(a.Now()))
		if err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "directory.sign", "user", target, nil)
	}, w)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
