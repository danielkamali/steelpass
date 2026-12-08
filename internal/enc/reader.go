package enc

import (
	"encoding/binary"
	"errors"
)

var ErrFormat = errors.New("malformed encoding")

// Reader parses what Builder writes. The server uses it to check statements
// clients sign (roots, directory entries) before storing them.
type Reader struct {
	b []byte
	i int
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }

func (r *Reader) Bytes() ([]byte, error) {
	if r.i+4 > len(r.b) {
		return nil, ErrFormat
	}
	n := int(binary.BigEndian.Uint32(r.b[r.i:]))
	r.i += 4
	if n < 0 || r.i+n > len(r.b) {
		return nil, ErrFormat
	}
	v := r.b[r.i : r.i+n]
	r.i += n
	return v, nil
}

func (r *Reader) Str() (string, error) {
	b, err := r.Bytes()
	return string(b), err
}

func (r *Reader) U64() (uint64, error) {
	b, err := r.Bytes()
	if err != nil || len(b) != 8 {
		return 0, ErrFormat
	}
	return binary.BigEndian.Uint64(b), nil
}

func (r *Reader) Label(want string) error {
	s, err := r.Str()
	if err != nil || s != want {
		return ErrFormat
	}
	return nil
}

func (r *Reader) Done() bool { return r.i == len(r.b) }

func (r *Reader) End() error {
	if !r.Done() {
		return ErrFormat
	}
	return nil
}
