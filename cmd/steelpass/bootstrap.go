package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/invites"
)

// bootstrap creates the organization and two founding-owner invites
// (decision B9). The organization stays unusable until both owners finish
// setup and sign the genesis root (docs/protocol.md §5.1).
func bootstrap(args []string) error {
	var owners ownerList
	cfg, d, err := open("bootstrap", args, func(fs *flag.FlagSet) { fs.Var(&owners, "owner", "founding owner email (twice)") })
	if err != nil {
		return err
	}
	defer d.Close()
	if len(owners) != 2 {
		return errors.New("give exactly two -owner addresses: approvals need two owners")
	}
	var emails []string
	for _, o := range owners {
		e, valid := invites.NormalizeEmail(o, cfg.EmailDomain)
		if !valid {
			return fmt.Errorf("%q is not an address at %s", o, cfg.EmailDomain)
		}
		emails = append(emails, e)
	}
	if emails[0] == emails[1] {
		return errors.New("the two owners must be different people")
	}
	ctx, now := context.Background(), time.Now()
	var links []string
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM org").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("this database is already bootstrapped")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO org (id, name, created_at) VALUES (1, ?, ?)", cfg.OrgName, db.Unix(now)); err != nil {
			return err
		}
		for _, e := range emails {
			tok, inv, err := invites.Create(ctx, tx, "", e, "owner", 72*time.Hour, nil, true, now)
			if err != nil {
				return err
			}
			links = append(links, fmt.Sprintf("%s  https://%s/i#%s", e, cfg.PublicHost, tok))
			if _, err := audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "bootstrap", Action: "org.bootstrap",
				TargetType: "invite", TargetID: inv.ID, Device: "server", Network: "Loopback", Detail: map[string]string{"email": e}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Println("Founding owner invites (single use, valid 72 hours). Hand each one over in person:")
	for _, l := range links {
		fmt.Println("  " + l)
	}
	return nil
}
