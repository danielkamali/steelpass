package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/devices"
)

// deviceAdd enrolls a founding owner's device from the server. It works
// only until the organization is ready; after that, admins enroll devices
// in Management with a passkey check.
//
//	steelpass device-add -config FILE -email owner@org -name "Eric's MacBook" -platform macOS -cert client.pem
//	steelpass device-add -config FILE -email owner@org -name "..." -fingerprint AB:CD:...
func deviceAdd(args []string) error {
	var email, name, platform, certFile, fingerprint string
	cfg, d, err := open("device-add", args, func(fs *flag.FlagSet) {
		fs.StringVar(&email, "email", "", "founding owner's email")
		fs.StringVar(&name, "name", "", "device name people will recognise")
		fs.StringVar(&platform, "platform", "", "for example macOS, Windows")
		fs.StringVar(&certFile, "cert", "", "client certificate (PEM) issued for the device")
		fs.StringVar(&fingerprint, "fingerprint", "", "SHA-256 fingerprint of the client certificate")
	})
	if err != nil {
		return err
	}
	defer d.Close()
	if (certFile == "") == (fingerprint == "") {
		return errors.New("give exactly one of -cert or -fingerprint")
	}
	if certFile != "" {
		b, err := os.ReadFile(certFile) // #nosec G304 -- operator-supplied path
		if err != nil {
			return err
		}
		if fingerprint, err = devices.FingerprintPEM(b); err != nil {
			return err
		}
	}
	if cfg.DeviceCertHeader == "" {
		fmt.Fprintln(os.Stderr, "warning: device_cert_header is empty in the config, so no request can match an enrolled device")
	}
	ctx, now := context.Background(), time.Now()
	var id string
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		var err error
		id, err = devices.EnrollFoundingOwner(ctx, tx, email, name, platform, fingerprint, now)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("enrolled %q for %s (device %s, certificate %s)\n", name, email, id, devices.Short(devices.Normalize(fingerprint)))
	return nil
}
