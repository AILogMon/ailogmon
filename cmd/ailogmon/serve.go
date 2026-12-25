// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/AILogMon/ailogmon/internal/connector/cwlogs"
	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/receiver"
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var ef engineFlags
	ef.register(fs)
	httpAddr := fs.String("http", "127.0.0.1:4318", "OTLP/HTTP listen address; empty to disable")
	grpcAddr := fs.String("grpc", "127.0.0.1:4317", "OTLP/gRPC listen address; empty to disable")
	keyEnv := fs.String("key-env", "AILOGMON_API_KEY", "environment variable holding the API key that senders must present")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (PEM) for both listeners; needs -tls-key")
	tlsKey := fs.String("tls-key", "", "TLS private key file (PEM)")
	tlsMin := fs.String("tls-min-version", "1.2", "lowest TLS version accepted: 1.2 or 1.3 (TLS 1.2 allows only ECDHE with AES-GCM or ChaCha20-Poly1305)")
	idle := fs.Duration("session-idle", 15*time.Minute, "close a session and anchor it in the agent chain after this long without events")
	var cw cloudWatchFlags
	cw.register(fs)
	_ = fs.Parse(args)

	listening := *httpAddr != "" || *grpcAddr != ""
	key := os.Getenv(*keyEnv)
	if listening && key == "" {
		return fmt.Errorf("set %s to the API key senders must present", *keyEnv)
	}
	tlsCfg, err := serverTLS(*tlsCert, *tlsKey, *tlsMin)
	if err != nil {
		return err
	}
	if !listening && len(cw.logGroups) == 0 {
		return fmt.Errorf("nothing to do: no listen address and no -cloudwatch-log-group")
	}
	eng, err := ef.build()
	if err != nil {
		return err
	}
	defer eng.close()
	keys := map[string]string{}
	if key != "" {
		keys[key] = ef.tenant
	}
	r := &receiver.Receiver{Keys: keys, Traces: eng.pipeline.Traces}

	sigctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(sigctx)
	defer cancel()

	pollers, err := cw.pollers(ctx, func(rss []*tracepb.ResourceSpans) error { return eng.pipeline.Traces(ef.tenant, rss) })
	if err != nil {
		return err
	}
	errc := make(chan error, 2+len(pollers))
	// The chain, detector and baseline lock themselves, so pollers and
	// receivers can feed the pipeline at the same time.
	var pwg sync.WaitGroup
	for _, p := range pollers {
		pwg.Add(1)
		go func(p *cwlogs.Poller) {
			defer pwg.Done()
			log.Printf("pulling spans from CloudWatch Logs group %s (%s) every %s", p.LogGroup, p.Region, cw.interval)
			if err := p.Run(ctx); err != nil {
				errc <- err
			}
		}(p)
	}
	var hs *http.Server
	if *httpAddr != "" {
		hs = &http.Server{Addr: *httpAddr, Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second, TLSConfig: tlsCfg}
		go func() {
			var err error
			if *tlsCert != "" {
				log.Printf("OTLP/HTTP listening on %s (TLS)", *httpAddr)
				err = hs.ListenAndServeTLS("", "")
			} else {
				log.Printf("OTLP/HTTP listening on %s", *httpAddr)
				err = hs.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	var gopts []grpc.ServerOption
	if tlsCfg != nil {
		gopts = append(gopts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	gs := r.GRPCServer(gopts...)
	if *grpcAddr != "" {
		lis, err := net.Listen("tcp", *grpcAddr)
		if err != nil {
			return err
		}
		go func() {
			log.Printf("OTLP/gRPC listening on %s (TLS %v)", *grpcAddr, *tlsCert != "")
			if err := gs.Serve(lis); err != nil {
				errc <- err
			}
		}()
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case runErr = <-errc:
			break loop
		case now := <-tick.C:
			if err := eng.anchorIdle(*idle, now); err != nil {
				log.Print(err)
			}
			if eng.baseline != nil {
				eng.baseline.CloseIdle(*idle, now)
			}
			if err := eng.saveBaseline(); err != nil {
				log.Print(err)
			}
		}
	}
	if runErr != nil {
		log.Printf("stopping: %v", runErr)
	} else {
		log.Print("shutting down")
	}
	cancel()
	if hs != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = hs.Shutdown(sctx)
		scancel()
	}
	gs.GracefulStop()
	// Wait for the CloudWatch pollers to finish their current delivery, so
	// no event reaches the chain after its sessions are closed below.
	pwg.Wait()
	// Anchor every open session so no evidence is left unanchored.
	err = eng.anchorIdle(0, time.Now())
	if eng.baseline != nil {
		eng.baseline.CloseIdle(0, time.Now())
	}
	if serr := eng.saveBaseline(); serr != nil && err == nil {
		err = serr
	}
	return errors.Join(runErr, err)
}

// serverTLS returns the TLS configuration of a listener, or nil without a
// certificate.
func serverTLS(certFile, keyFile, minVersion string) (*tls.Config, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("-tls-cert and -tls-key go together")
	}
	if certFile == "" {
		return nil, nil
	}
	cfg, err := cryptosuite.ServerTLS(minVersion)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}
