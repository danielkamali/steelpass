// Package db opens the SQLite database with the required pragmas and applies
// the schema. Every query in SteelPass is parameterized (prepared by
// database/sql); never build SQL from strings.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaV1 string

// Q is satisfied by both *sql.DB and *sql.Tx.
type Q interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const pragmas = "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
	"&_pragma=synchronous(FULL)&_pragma=secure_delete(ON)&_txlock=immediate"

// Open creates the file with mode 0600 if needed, refuses a file that other
// users can read, and applies migrations.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- operator-supplied data dir
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("database %s has mode %o; it must be 0600", path, st.Mode().Perm())
	}
	d, err := sql.Open("sqlite", "file:"+path+pragmas)
	if err != nil {
		return nil, err
	}
	// One connection: writes are serialized (the audit hash chain depends on
	// it) and SQLITE_BUSY cannot happen. Plenty for ~50 people.
	d.SetMaxOpenConns(1)
	d.SetConnMaxIdleTime(0)
	if err := migrate(ctx, d); err != nil {
		_ = d.Close()
		return nil, err
	}
	var fk int
	if err := d.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		_ = d.Close()
		return nil, errors.New("foreign keys are not enabled")
	}
	return d, nil
}

func migrate(ctx context.Context, d *sql.DB) error {
	var v int
	if err := d.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= 1 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schemaV1); err != nil {
		return fmt.Errorf("schema v1: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "PRAGMA user_version = 1"); err != nil {
		return err
	}
	return tx.Commit()
}

// Tx runs fn in a transaction and commits if it returns nil.
func Tx(ctx context.Context, d *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func Unix(t time.Time) int64 { return t.UTC().Unix() }
