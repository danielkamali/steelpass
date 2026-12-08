package enc

import (
	"encoding/hex"
	"testing"
)

// Same vector as web/test/crypto.test.ts: both sides must encode identically.
func TestVectorMatchesClient(t *testing.T) {
	got := hex.EncodeToString(New("sp1-test").Str("ab").U64(1).Bytes([]byte{0xff}).Out())
	want := "00000008" + "7370312d74657374" + "00000002" + "6162" + "00000008" + "0000000000000001" + "00000001" + "ff"
	if got != want {
		t.Fatalf("got %s", got)
	}
}

func TestReaderRoundTrip(t *testing.T) {
	b := New("sp1-x").Str("a").U64(7).Bytes([]byte{1, 2}).Out()
	r := NewReader(b)
	if err := r.Label("sp1-x"); err != nil {
		t.Fatal(err)
	}
	s, _ := r.Str()
	n, _ := r.U64()
	v, _ := r.Bytes()
	if s != "a" || n != 7 || len(v) != 2 || r.End() != nil {
		t.Fatal("round trip failed")
	}
	if err := NewReader(append(b, 0)).Label("sp1-x"); err != nil {
		t.Fatal(err)
	}
	r = NewReader(b[:len(b)-1])
	_ = r.Label("sp1-x")
	_, _ = r.Str()
	_, _ = r.U64()
	if _, err := r.Bytes(); err == nil {
		t.Fatal("truncated field accepted")
	}
	if err := NewReader(b).Label("sp1-y"); err == nil {
		t.Fatal("wrong label accepted")
	}
}
