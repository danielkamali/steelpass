package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/invites"
	"steelpass/internal/lockdown"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

// Setup is public-listener only (docs/protocol.md §5.2).
func (a *App) setupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/setup/redeem", a.h(a.setupRedeem))
	mux.HandleFunc("POST /api/setup/register/begin", a.h(a.setupBegin))
	mux.HandleFunc("POST /api/setup/register/finish", a.h(a.setupFinish))
}

type tokenIn struct {
	Token string `json:"token"`
}

// findInvite applies the rate limit and the lockdown pause before looking up a token.
func (a *App) findInvite(w http.ResponseWriter, r *http.Request, tok string) (*invites.Invite, error) {
	ctx, now := r.Context(), a.Now()
	ip := clientIP(r).String()
	// Setup makes several requests per person, and an office may share one
	// address, so only failed lookups are tightly limited (§9).
	if a.inviteFailLimit.Exceeded(ip, now) || !a.inviteLimit.Allow(ip, now) {
		return nil, errRateLimited
	}
	if ld, err := lockdown.Get(ctx, a.DB); err != nil {
		return nil, err
	} else if ld.Active {
		return nil, errLockdown
	}
	inv, err := invites.Find(ctx, a.DB, tok, now)
	if errors.Is(err, invites.ErrInvalid) {
		a.inviteFailLimit.Allow(ip, now)
	}
	if err != nil {
		return nil, err
	}
	// The Cloudflare Access identity must be the invited address, so a
	// forwarded or leaked link is useless to anyone else.
	if cl := accessClaims(r); cl == nil || !strings.EqualFold(cl.Email, inv.Email) {
		return nil, invites.ErrInvalid
	}
	return inv, nil
}

func (a *App) setupRedeem(w http.ResponseWriter, r *http.Request) error {
	var in tokenIn
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	inv, err := a.findInvite(w, r, in.Token)
	if err != nil {
		return err
	}
	inviter := ""
	if inv.CreatedBy != "" {
		if u, err := users.Get(r.Context(), a.DB, inv.CreatedBy); err == nil {
			inviter = label(u)
		}
	}
	roots, err := loadRoots(r.Context(), a.DB)
	if err != nil {
		return err
	}
	// The root chain lets the new person's device match the genesis prefix
	// from the link fragment and pin the full hash in their key bundle.
	return ok(w, map[string]any{"email": inv.Email, "role": inv.Role, "expiresAt": inv.ExpiresAt,
		"invitedBy": inviter, "org": a.Cfg.OrgName, "founding": inv.Bootstrap, "roots": roots})
}

func (a *App) setupBegin(w http.ResponseWriter, r *http.Request) error {
	var in tokenIn
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	inv, err := a.findInvite(w, r, in.Token)
	if err != nil {
		return err
	}
	draft := users.Draft(inv.Email, "")
	opts, data, err := a.Passkeys.BeginRegistration(draft, a.Cfg.PublicOrigin())
	if err != nil {
		return err
	}
	id, err := sessions.SaveCeremony(r.Context(), a.DB, &sessions.Ceremony{Kind: "register", InviteID: inv.ID, Data: *data}, a.Now())
	if err != nil {
		return err
	}
	return ok(w, ceremonyReply{id, opts})
}

// keyBundle is the user's public keys and their two wrapped private-key
// bundles. The server checks only sizes and KDF minimums; it can't open them.
type keyBundle struct {
	BoxPK     []byte `json:"boxPk"`
	SignPK    []byte `json:"signPk"`
	WrappedMP []byte `json:"wrappedMp"`
	SaltMP    []byte `json:"saltMp"`
	KdfOps    int64  `json:"kdfOps"`
	KdfMem    int64  `json:"kdfMem"`
	WrappedRC []byte `json:"wrappedRc"`
	SaltRC    []byte `json:"saltRc"`
	RcOps     int64  `json:"rcOps"`
	RcMem     int64  `json:"rcMem"`
}

// Bundle plaintext is box_sk(32) ‖ sign_sk(64) ‖ genesis hash(32); sealed it is
// version(1) ‖ nonce(24) ‖ ciphertext(128) ‖ tag(16).
const wrappedBundleLen = 1 + 24 + 128 + 16

// Argon2id floors: libsodium INTERACTIVE (ops 2, 64 MiB). MODERATE is the
// default (P3); the client may fall back one step if memory runs out.
const (
	minOps = 2
	minMem = 64 << 20
)

func (k *keyBundle) valid() bool {
	return len(k.BoxPK) == 32 && len(k.SignPK) == 32 && len(k.SaltMP) == 16 && len(k.SaltRC) == 16 &&
		len(k.WrappedMP) == wrappedBundleLen && len(k.WrappedRC) == wrappedBundleLen &&
		k.KdfOps >= minOps && k.KdfMem >= minMem && k.RcOps >= minOps && k.RcMem >= minMem &&
		k.KdfOps <= 16 && k.KdfMem <= 1<<30 && k.RcOps <= 16 && k.RcMem <= 1<<30
}

func (a *App) setupFinish(w http.ResponseWriter, r *http.Request) error {
	ctx, now := r.Context(), a.Now()
	var in struct {
		Ceremony    string          `json:"ceremony"`
		Token       string          `json:"token"`
		UserID      string          `json:"userId"` // chosen by the client: the key bundle's AD binds it
		Credential  json.RawMessage `json:"credential"`
		PasskeyName string          `json:"passkeyName"`
		PasskeyKind string          `json:"passkeyKind"`
		Name        string          `json:"name"`
		Keys        keyBundle       `json:"keys"`
		InviteMAC   []byte          `json:"inviteMac"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	in.Name, in.PasskeyName = strings.TrimSpace(in.Name), strings.TrimSpace(in.PasskeyName)
	if !ids.Valid(in.UserID) || !in.Keys.valid() || len(in.Name) == 0 || len(in.Name) > 80 || len(in.PasskeyName) == 0 || len(in.PasskeyName) > 60 {
		return errBadRequest
	}
	inv, err := a.findInvite(w, r, in.Token)
	if err != nil {
		return err
	}
	if !inv.Bootstrap && len(in.InviteMAC) != 32 {
		return errBadRequest
	}
	cer, err := sessions.TakeCeremony(ctx, a.DB, in.Ceremony, "register", "", nil, now)
	if err != nil {
		return err
	}
	if cer.InviteID != inv.ID {
		return errPasskey
	}
	draft := users.Draft(inv.Email, in.Name)
	draft.Handle = cer.Data.UserID
	cred, err := a.Passkeys.FinishRegistration(draft, cer.Data, in.Credential)
	if err != nil {
		return errPasskey
	}
	pol, err := policy.Load(ctx, a.DB)
	if err != nil {
		return err
	}
	var tok string
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if err := invites.MarkUsed(ctx, tx, inv.ID, now); err != nil {
			return err
		}
		u, err := users.Create(ctx, tx, in.UserID, inv.Email, in.Name, inv.Role, cer.Data.UserID, now)
		if err != nil {
			return err
		}
		k := in.Keys
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_keys (user_id, box_pk, sign_pk, wrapped_mp, salt_mp, kdf_ops, kdf_mem,
			wrapped_rc, salt_rc, rc_ops, rc_mem, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			u.ID, k.BoxPK, k.SignPK, k.WrappedMP, k.SaltMP, k.KdfOps, k.KdfMem, k.WrappedRC, k.SaltRC, k.RcOps, k.RcMem, db.Unix(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO directory (user_id, invite_mac, invite_id) VALUES (?,?,?)", u.ID, in.InviteMAC, inv.ID); err != nil {
			return err
		}
		if _, err := users.AddPasskey(ctx, tx, u.ID, in.PasskeyName, in.PasskeyKind, cred, now); err != nil {
			return err
		}
		s := &sessions.Session{}
		tok, s, err = sessions.Create(ctx, tx, u.ID, ListenerPublic, now, pol.SessionAbsolute,
			sessions.Meta{Client: clientLabel(r), Network: a.network(r)})
		if err != nil {
			return err
		}
		c := &reqCtx{Listener: ListenerPublic, Sess: s, User: u}
		if err := a.record(ctx, tx, r, c, "invite.use", "invite", inv.ID, map[string]string{"role": inv.Role}); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "passkey.add", "user", u.ID, map[string]string{"count": "1"})
	})
	if err != nil {
		return err
	}
	setSessionCookie(w, ListenerPublic, tok)
	return ok(w, map[string]any{"passkeysRequired": pol.PasskeysMin, "passkeys": 1})
}
