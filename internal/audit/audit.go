// Package audit is the append-only, hash-chained audit log
// (docs/protocol.md §11). Rows are only ever inserted; triggers in the
// schema reject UPDATE and DELETE. Details must never contain secrets,
// entry titles or any other plaintext a vault owns.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/enc"
)

type Event struct {
	ActorID    string // user id, or "system", or "anonymous"
	ActorLabel string // display name at the time, or the email that was tried
	Action     string // e.g. "auth.signin"; see Actions
	TargetType string
	TargetID   string
	Device     string
	Network    string
	Detail     map[string]string
}

type Row struct {
	Seq        int64             `json:"seq"`
	At         int64             `json:"at"`
	ActorID    string            `json:"actorId"`
	ActorLabel string            `json:"actor"`
	Action     string            `json:"action"`
	TargetType string            `json:"targetType"`
	TargetID   string            `json:"targetId"`
	Device     string            `json:"device"`
	Network    string            `json:"network"`
	Detail     map[string]string `json:"detail"`
	PrevHash   []byte            `json:"prev"`
	Hash       []byte            `json:"hash"`
}

var zeroHash = make([]byte, 32)

// Append adds one event inside the caller's transaction, so the event and
// the change it describes commit together or not at all.
func Append(ctx context.Context, tx *sql.Tx, now time.Time, e Event) (int64, error) {
	if !known[e.Action] {
		return 0, fmt.Errorf("audit: unknown action %q", e.Action)
	}
	detail, err := json.Marshal(nonNil(e.Detail)) // map keys are sorted, so this is deterministic
	if err != nil {
		return 0, err
	}
	prevSeq, prev := int64(0), zeroHash
	err = tx.QueryRowContext(ctx, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&prevSeq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	r := Row{Seq: prevSeq + 1, At: db.Unix(now), ActorID: e.ActorID, ActorLabel: e.ActorLabel, Action: e.Action,
		TargetType: e.TargetType, TargetID: e.TargetID, Device: e.Device, Network: e.Network, PrevHash: prev}
	r.Hash = hashRow(r, detail)
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events
		(seq, at, actor_id, actor_label, action, target_type, target_id, device_label, network_label, detail, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Seq, r.At, r.ActorID, r.ActorLabel, r.Action, r.TargetType, r.TargetID, r.Device, r.Network, string(detail), r.PrevHash, r.Hash)
	return r.Seq, err
}

func hashRow(r Row, detail []byte) []byte {
	b := enc.New("sp1-audit").I64(r.Seq).Bytes(r.PrevHash).I64(r.At).Str(r.ActorID).Str(r.ActorLabel).Str(r.Action).
		Str(r.TargetType).Str(r.TargetID).Str(r.Device).Str(r.Network).Bytes(detail)
	h := sha256.Sum256(b.Out())
	return h[:]
}

// BrokenError says where the chain stops being valid.
type BrokenError struct {
	Seq    int64
	Reason string
}

func (e *BrokenError) Error() string {
	return fmt.Sprintf("audit chain broken at seq %d: %s", e.Seq, e.Reason)
}

// Verify recomputes every hash. It returns the number of events and the head hash.
func Verify(ctx context.Context, q db.Q) (int64, []byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq, at, actor_id, actor_label, action, target_type, target_id,
		device_label, network_label, detail, prev_hash, hash FROM audit_events ORDER BY seq`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var n int64
	prev := zeroHash
	for rows.Next() {
		var r Row
		var detail string
		if err := rows.Scan(&r.Seq, &r.At, &r.ActorID, &r.ActorLabel, &r.Action, &r.TargetType, &r.TargetID,
			&r.Device, &r.Network, &detail, &r.PrevHash, &r.Hash); err != nil {
			return n, nil, err
		}
		switch {
		case r.Seq != n+1:
			return n, nil, &BrokenError{r.Seq, "gap in sequence numbers"}
		case !bytes.Equal(r.PrevHash, prev):
			return n, nil, &BrokenError{r.Seq, "previous hash does not match"}
		case !bytes.Equal(hashRow(r, []byte(detail)), r.Hash):
			return n, nil, &BrokenError{r.Seq, "event hash does not match its contents"}
		}
		prev, n = r.Hash, n+1
	}
	return n, prev, rows.Err()
}

// Filter selects events for the audit screen and My activity.
type Filter struct {
	ActorID string
	Device  string
	Prefix  string // action prefix such as "auth."
	From    int64
	To      int64
	Limit   int
	Before  int64 // seq cursor, 0 = newest
}

func List(ctx context.Context, q db.Q, f Filter) ([]Row, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.To == 0 {
		f.To = 1<<62 - 1
	}
	if f.Before == 0 {
		f.Before = 1<<62 - 1
	}
	rows, err := q.QueryContext(ctx, `SELECT seq, at, actor_id, actor_label, action, target_type, target_id,
		device_label, network_label, detail, prev_hash, hash FROM audit_events
		WHERE (? = '' OR actor_id = ?) AND (? = '' OR device_label = ?) AND action LIKE ? || '%' ESCAPE '\'
		AND at BETWEEN ? AND ? AND seq < ? ORDER BY seq DESC LIMIT ?`,
		f.ActorID, f.ActorID, f.Device, f.Device, escapeLike(f.Prefix), f.From, f.To, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var detail string
		if err := rows.Scan(&r.Seq, &r.At, &r.ActorID, &r.ActorLabel, &r.Action, &r.TargetType, &r.TargetID,
			&r.Device, &r.Network, &detail, &r.PrevHash, &r.Hash); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(detail), &r.Detail); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	var b bytes.Buffer
	for _, c := range s {
		if c == '%' || c == '_' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
