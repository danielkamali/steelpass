package config

import (
	"strings"
	"testing"
)

func TestExampleConfigIsValid(t *testing.T) {
	if _, err := Load("../../deploy/config.example.json"); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeListenersRejected(t *testing.T) {
	c, err := Load("../../deploy/config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	bad := *c
	bad.PublicListen = "0.0.0.0:8080"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("public listener on all interfaces accepted: %v", err)
	}
	bad = *c
	bad.MgmtListen = "127.0.0.1:8443"
	if err := bad.Validate(); err == nil {
		t.Fatal("management listener on loopback accepted")
	}
	bad = *c
	bad.RPID = "other.org"
	if err := bad.Validate(); err == nil {
		t.Fatal("rp_id unrelated to hosts accepted")
	}
}
