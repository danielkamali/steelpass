package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net/http"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"steelpass/internal/app"
	"steelpass/internal/audit"
	"steelpass/internal/cfaccess"
	"steelpass/internal/db"
	"steelpass/web"
)

func serve(args []string) error {
	cfg, d, err := open("serve", args, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	unlock, err := db.Lock(cfg.DataDir)
	if err != nil {
		return err
	}
	defer unlock()
	log := logger()
	access, err := cfaccess.New(cfg.Access.JWKSFile, cfg.Access.Audience, cfg.Access.Issuer)
	if err != nil {
		return err
	}
	pk, err := app.NewPasskeys(cfg.RPID, cfg.OrgName, []string{cfg.PublicOrigin(), cfg.MgmtOrigin()})
	if err != nil {
		return err
	}
	key, err := audit.LoadOrCreateKey(filepath.Join(cfg.DataDir, "audit-ed25519.key"))
	if err != nil {
		return err
	}
	a := app.New(cfg, d, access, pk, key, log)
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return err
	}
	if _, err := fs.Stat(dist, "index.html"); err != nil {
		return errors.New("binary was built without the frontend; run make build")
	}
	a.Static = dist

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go a.Background(ctx, access.Reload)

	public := server(cfg.PublicListen, a.PublicHandler())
	mgmt := server(cfg.MgmtListen, a.MgmtHandler())
	mgmt.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}

	errs := make(chan error, 2)
	go func() { errs <- public.ListenAndServe() }()
	go func() { errs <- mgmt.ListenAndServeTLS(cfg.MgmtTLSCert, cfg.MgmtTLSKey) }()
	log.Info("steelpass started", "public", cfg.PublicListen, "mgmt", cfg.MgmtListen)

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdown)
	_ = mgmt.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}
