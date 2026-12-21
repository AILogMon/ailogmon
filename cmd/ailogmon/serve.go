// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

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
	"syscall"
	"time"

	"github.com/AILogMon/ailogmon/internal/receiver"
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var ef engineFlags
	ef.register(fs)
	httpAddr := fs.String("http", "127.0.0.1:4318", "OTLP/HTTP listen address; empty to disable")
	grpcAddr := fs.String("grpc", "127.0.0.1:4317", "OTLP/gRPC listen address; empty to disable")
	keyEnv := fs.String("key-env", "AILOGMON_API_KEY", "environment variable holding the API key that senders must present")
	idle := fs.Duration("session-idle", 15*time.Minute, "close a session and anchor it in the agent chain after this long without events")
	_ = fs.Parse(args)

	key := os.Getenv(*keyEnv)
	if key == "" {
		return fmt.Errorf("set %s to the API key senders must present", *keyEnv)
	}
	eng, err := ef.build()
	if err != nil {
		return err
	}
	defer eng.closer.Close()
	r := &receiver.Receiver{Keys: map[string]string{key: ef.tenant}, Traces: eng.pipeline.Traces}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 2)
	var hs *http.Server
	if *httpAddr != "" {
		hs = &http.Server{Addr: *httpAddr, Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			log.Printf("OTLP/HTTP listening on %s", *httpAddr)
			if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	gs := r.GRPCServer()
	if *grpcAddr != "" {
		lis, err := net.Listen("tcp", *grpcAddr)
		if err != nil {
			return err
		}
		go func() {
			log.Printf("OTLP/gRPC listening on %s", *grpcAddr)
			if err := gs.Serve(lis); err != nil {
				errc <- err
			}
		}()
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Print("shutting down")
			if hs != nil {
				sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = hs.Shutdown(sctx)
				cancel()
			}
			gs.GracefulStop()
			// Anchor every open session so no evidence is left unanchored.
			anchors, err := eng.chain.CloseIdle(0, time.Now())
			for _, a := range anchors {
				eng.out.Anchor(a)
			}
			return err
		case err := <-errc:
			return err
		case now := <-tick.C:
			anchors, err := eng.chain.CloseIdle(*idle, now)
			if err != nil {
				log.Print(err)
			}
			for _, a := range anchors {
				eng.out.Anchor(a)
			}
		}
	}
}
