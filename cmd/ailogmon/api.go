// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

// SECURITY CONTEXT
// Entry Points  : command-line arguments; two environment variables; HTTP (internal/readapi)
// Trust Boundary: the operator is trusted, HTTP clients are not
// Data Sinks    : HTTP responses; stderr
// Auth Required : Yes - the bearer key in AILOGMON_READ_KEY
// Sensitive Data: Yes - the key, never printed; redacted evidence
// Known Risks   : without TLS the key and the data travel in clear text
// Created       : 2026-12-25

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AILogMon/ailogmon/internal/readapi"
)

const (
	readKeyEnv = "AILOGMON_READ_KEY"
	minReadKey = 32 // characters
)

// readAPIKey returns the key that clients must present.
func readAPIKey() (string, error) {
	key := os.Getenv(readKeyEnv)
	if len(key) < minReadKey || strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", fmt.Errorf("set %s to a key of at least %d printable ASCII characters without spaces, for example from: openssl rand -hex 32", readKeyEnv, minReadKey)
	}
	// [SECURE]: every agent holds the ingest key, and must not read the evidence with it.
	if key == strings.TrimSpace(os.Getenv("AILOGMON_API_KEY")) {
		return "", fmt.Errorf("%s must not be the same as AILOGMON_API_KEY", readKeyEnv)
	}
	return key, nil
}

// api serves read-only queries. It calls ready, if not nil, once it listens.
func api(args []string, ready func(net.Addr)) error {
	fs := flag.NewFlagSet("api", flag.ExitOnError)
	var cfg readapi.Config
	fs.Func("evidence", "evidence `file` that serve or import writes with -out; repeat for more files, oldest first", func(s string) error {
		cfg.Evidence = append(cfg.Evidence, s)
		return nil
	})
	fs.StringVar(&cfg.DecisionLog, "decision-log", "", "decision log, by default <baseline-file>"+decisionSuffix+" of serve")
	keyFiles := publicKeyFlag(fs)
	fs.StringVar(&cfg.Tenant, "tenant", "", "tenant whose records are returned (required)")
	listen := fs.String("listen", "127.0.0.1:4320", "HTTP listen address")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (PEM); needs -tls-key")
	tlsKey := fs.String("tls-key", "", "TLS private key file (PEM)")
	tlsMin := fs.String("tls-min-version", "1.2", "lowest TLS version accepted: 1.2 or 1.3")
	maxMiB := fs.Int("max-mib", 128, "memory for events, and the same again for findings, in MiB (1 to 1024); the oldest are dropped")
	checkMiB := fs.Int64("check-max-mib", 256, "largest total size of the files for the evidence check, in MiB (1 to 65536)")
	fs.DurationVar(&cfg.CheckEvery, "check-interval", 5*time.Minute, "time between two evidence checks, at least 1s")
	_ = fs.Parse(args)
	switch {
	case fs.NArg() > 0 || len(cfg.Evidence) == 0:
		return errors.New("usage: ailogmon api -evidence FILE [-evidence FILE]... -tenant T [flags]")
	case cfg.Tenant == "":
		return errors.New("-tenant is required")
	case *maxMiB < 1 || *maxMiB > 1024 || *checkMiB < 1 || *checkMiB > 65536 || cfg.CheckEvery < time.Second:
		return errors.New("-max-mib, -check-max-mib or -check-interval is out of range")
	}
	cfg.MaxBytes, cfg.MaxCheckBytes = *maxMiB<<20, *checkMiB<<20
	var err error
	if cfg.Key, err = readAPIKey(); err != nil {
		return err
	}
	var bad string
	if cfg.Verifier, bad, err = readVerifier(*keyFiles); err != nil {
		return fmt.Errorf("public key %s: %w", printable(bad), err)
	}
	tlsCfg, err := serverTLS(*tlsCert, *tlsKey, *tlsMin)
	if err != nil {
		return err
	}
	srv, err := readapi.New(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	if a, ok := lis.Addr().(*net.TCPAddr); tlsCfg == nil && (!ok || !a.IP.IsLoopback()) {
		log.Printf("WARNING: listening on %s without TLS: the key and the data can be read on the network. Use -tls-cert and -tls-key", lis.Addr())
	}
	go srv.Follow(ctx)
	go srv.Check(ctx)
	hs := srv.HTTPServer(tlsCfg)
	errc := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			errc <- hs.ServeTLS(lis, "", "")
		} else {
			errc <- hs.Serve(lis)
		}
	}()
	log.Printf("read-only API listening on %s (TLS %v)", lis.Addr(), tlsCfg != nil)
	if ready != nil {
		ready(lis.Addr())
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Print("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if hs.Shutdown(sctx) != nil {
		_ = hs.Close() // a client that reads slowly must not turn this into a failure
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
