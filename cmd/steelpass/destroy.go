package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"steelpass/internal/db"
)

// steelpass destroy -config FILE -confirm "Org Name"
// After an approved decommission and its 7-day hold: deletes the database,
// the audit key, Access keys and every backup. It can't be undone.
func destroyCmd(args []string) error {
	var confirm string
	cfg, d, err := open("destroy", args, func(fs *flag.FlagSet) {
		fs.StringVar(&confirm, "confirm", "", "the organization name, typed exactly")
	})
	if err != nil {
		return err
	}
	unlock, err := db.Lock(cfg.DataDir)
	if err != nil {
		_ = d.Close()
		return err
	}
	defer unlock()
	var at int64
	_ = d.QueryRowContext(context.Background(), "SELECT COALESCE(decommission_at, 0) FROM org WHERE id = 1").Scan(&at)
	_ = d.Close()
	switch {
	case at == 0:
		return errors.New("no approved decommission: an Owner requests it in Danger zone and another approves")
	case time.Now().Unix() < at:
		return fmt.Errorf("the 7-day hold ends %s; an Owner can still cancel it", time.Unix(at, 0).Format(time.RFC1123))
	case confirm != cfg.OrgName:
		return fmt.Errorf("type -confirm %q exactly", cfg.OrgName)
	}
	var removed int
	for _, name := range []string{"steelpass.db", "steelpass.db-wal", "steelpass.db-shm", "audit-ed25519.key", "access-certs.json"} {
		if os.Remove(filepath.Join(cfg.DataDir, name)) == nil {
			removed++
		}
	}
	backups := regexp.MustCompile(`^steelpass-\d{8}T\d{6}Z\.db\.age$`)
	if entries, err := os.ReadDir(cfg.BackupDir); err == nil {
		for _, e := range entries {
			if backups.MatchString(e.Name()) && os.Remove(filepath.Join(cfg.BackupDir, e.Name())) == nil {
				removed++
			}
		}
	}
	fmt.Printf("destroyed %d files. Remove copies of backups kept elsewhere, the age key, and the Cloudflare tunnel and Access application by hand.\n", removed)
	return nil
}
