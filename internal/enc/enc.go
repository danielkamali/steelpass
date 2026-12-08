// Package enc builds the canonical, length-prefixed byte strings that SteelPass
// signs, MACs, hashes or uses as AEAD associated data (docs/protocol.md §1.1).
// The label and every field are written as u32be(len) ‖ bytes, so no two
// different field lists can produce the same output.
package enc

import "encoding/binary"

type Builder struct{ b []byte }

// New starts a byte string with a domain label such as "sp1-audit".
func New(label string) *Builder {
	b := &Builder{}
	return b.Str(label)
}

func (b *Builder) Bytes(p []byte) *Builder {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(p))) // #nosec G115 -- inputs are bounded far below 4 GiB by request limits
	b.b = append(b.b, l[:]...)
	b.b = append(b.b, p...)
	return b
}

func (b *Builder) Str(s string) *Builder { return b.Bytes([]byte(s)) }

func (b *Builder) U64(v uint64) *Builder {
	var x [8]byte
	binary.BigEndian.PutUint64(x[:], v)
	return b.Bytes(x[:])
}

func (b *Builder) I64(v int64) *Builder { return b.U64(uint64(v)) } // #nosec G115 -- two's complement is the intended encoding

func (b *Builder) Out() []byte { return b.b }
