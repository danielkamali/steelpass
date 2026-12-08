package db

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// ErrLocked means another SteelPass process holds the data directory.
var ErrLocked = errors.New("the data directory is in use: stop the steelpass service first")

// Lock takes an exclusive lock on dataDir. The server holds it while it runs;
// restore needs it, so a restore can't swap the database under a live server.
func Lock(dataDir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dataDir, "steelpass.lock"), os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- operator data dir
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- fd fits in int
		_ = f.Close()
		return nil, ErrLocked
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115
		_ = f.Close()
	}, nil
}
