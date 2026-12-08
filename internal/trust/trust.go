// Package trust parses and checks the signed statements clients produce:
// root statements, directory entries, folder genesis and key wraps
// (docs/protocol.md §3–4). Clients are the real verifiers; the server checks
// too, so a buggy or hostile client can't store garbage others must reject.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"sort"

	"golang.org/x/crypto/blake2b"

	"steelpass/internal/enc"
)

var ErrStatement = errors.New("malformed or unsigned statement")

var ZeroHash = make([]byte, 32)

type Owner struct {
	UserID string
	SignPK []byte
}

type Root struct {
	Seq        uint64
	Prev       []byte
	Owners     []Owner
	RecoveryPK []byte
	IssuedAt   uint64
}

func Hash(b []byte) []byte {
	h := blake2b.Sum256(b)
	return h[:]
}

func ParseRoot(b []byte) (*Root, error) {
	r := enc.NewReader(b)
	var out Root
	var err error
	if r.Label("sp1-root") != nil {
		return nil, ErrStatement
	}
	if out.Seq, err = r.U64(); err != nil {
		return nil, ErrStatement
	}
	if out.Prev, err = r.Bytes(); err != nil || len(out.Prev) != 32 {
		return nil, ErrStatement
	}
	set, err := r.Bytes()
	if err != nil {
		return nil, ErrStatement
	}
	if out.RecoveryPK, err = r.Bytes(); err != nil || (len(out.RecoveryPK) != 0 && len(out.RecoveryPK) != 32) {
		return nil, ErrStatement
	}
	if out.IssuedAt, err = r.U64(); err != nil || r.End() != nil {
		return nil, ErrStatement
	}
	sr := enc.NewReader(set)
	for !sr.Done() {
		id, err1 := sr.Str()
		pk, err2 := sr.Bytes()
		if err1 != nil || err2 != nil || len(pk) != ed25519.PublicKeySize {
			return nil, ErrStatement
		}
		out.Owners = append(out.Owners, Owner{id, pk})
	}
	if !sort.SliceIsSorted(out.Owners, func(i, j int) bool { return out.Owners[i].UserID < out.Owners[j].UserID }) {
		return nil, ErrStatement
	}
	for i := 1; i < len(out.Owners); i++ {
		if out.Owners[i].UserID == out.Owners[i-1].UserID {
			return nil, ErrStatement
		}
	}
	return &out, nil
}

func (r *Root) Owner(userID string) *Owner {
	for i := range r.Owners {
		if r.Owners[i].UserID == userID {
			return &r.Owners[i]
		}
	}
	return nil
}

type Directory struct {
	UserID   string
	Email    string
	BoxPK    []byte
	SignPK   []byte
	IssuedAt uint64
	RootHash []byte
}

func ParseDirectory(b []byte) (*Directory, error) {
	r := enc.NewReader(b)
	var d Directory
	var errs [6]error
	if r.Label("sp1-dir") != nil {
		return nil, ErrStatement
	}
	d.UserID, errs[0] = r.Str()
	d.Email, errs[1] = r.Str()
	d.BoxPK, errs[2] = r.Bytes()
	d.SignPK, errs[3] = r.Bytes()
	d.IssuedAt, errs[4] = r.U64()
	d.RootHash, errs[5] = r.Bytes()
	if errors.Join(errs[:]...) != nil || r.End() != nil || len(d.BoxPK) != 32 || len(d.SignPK) != 32 || len(d.RootHash) != 32 {
		return nil, ErrStatement
	}
	return &d, nil
}

func GenesisMessage(folderID, creatorID string) []byte {
	return enc.New("sp1-folder").Str(folderID).Str(creatorID).Out()
}

func WrapMessage(folderID string, keyVersion int64, recipientID string, sealed []byte) []byte {
	return enc.New("sp1-wrap").Str(folderID).I64(keyVersion).Str(recipientID).Bytes(sealed).Out()
}

// Verify checks an Ed25519 signature with sizes checked first.
func Verify(pk, msg, sig []byte) bool {
	return len(pk) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pk, msg, sig)
}

func Equal(a, b []byte) bool { return bytes.Equal(a, b) }
