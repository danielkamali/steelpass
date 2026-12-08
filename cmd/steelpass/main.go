// Command steelpass runs the vault server and its admin commands.
//
//	steelpass serve        -config /etc/steelpass/config.json
//	steelpass bootstrap    -config ... -owner a@org -owner b@org
//	steelpass audit-verify -config ...
//	steelpass audit-export -config ... > audit.jsonl
//	steelpass device-add   -config ... -email owner@org -name NAME -cert client.pem
//	steelpass backup       -config ...
//	steelpass restore-test -config ... -identity KEYFILE [-backup NAME]
//	steelpass restore      -config ... -backup NAME -identity KEYFILE -token TOKEN
//	steelpass destroy      -config ... -confirm "Org Name"   (after an approved decommission and its hold)
package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"steelpass/internal/audit"
	"steelpass/internal/config"
	"steelpass/internal/db"
)

func main() {
	// Everything the process creates (database, WAL files, keys) is private.
	syscall.Umask(0o077)
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "bootstrap":
		err = bootstrap(args)
	case "audit-verify":
		err = auditVerify(args)
	case "audit-export":
		err = auditExport(args)
	case "device-add":
		err = deviceAdd(args)
	case "backup":
		err = backupCmd(args)
	case "restore-test":
		err = restoreTestCmd(args)
	case "restore":
		err = restoreCmd(args)
	case "destroy":
		err = destroyCmd(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "steelpass:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: steelpass serve|bootstrap|audit-verify|audit-export|device-add|backup|restore-test|restore|destroy -config FILE")
	os.Exit(2)
}

type ownerList []string

func (o *ownerList) String() string     { return strings.Join(*o, ",") }
func (o *ownerList) Set(v string) error { *o = append(*o, v); return nil }

// open loads the config and database. It refuses to run as root.
func open(name string, args []string, extra func(*flag.FlagSet)) (*config.Config, *sql.DB, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("config", "/etc/steelpass/config.json", "config file")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if os.Geteuid() == 0 {
		return nil, nil, errors.New("refusing to run as root; use the dedicated steelpass user")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, nil, err
	}
	d, err := db.Open(context.Background(), filepath.Join(cfg.DataDir, "steelpass.db"))
	return cfg, d, err
}

func logger() *slog.Logger { return slog.New(slog.NewJSONHandler(os.Stderr, nil)) }

func auditVerify(args []string) error {
	_, d, err := open("audit-verify", args, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	n, head, err := audit.Verify(context.Background(), d)
	if err != nil {
		return err
	}
	fmt.Printf("hash chain verified: %d events, head %s\n", n, hex.EncodeToString(head))
	return nil
}

func auditExport(args []string) error {
	cfg, d, err := open("audit-export", args, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	key, err := audit.LoadOrCreateKey(filepath.Join(cfg.DataDir, "audit-ed25519.key"))
	if err != nil {
		return err
	}
	return audit.Export(context.Background(), d, os.Stdout, key)
}
