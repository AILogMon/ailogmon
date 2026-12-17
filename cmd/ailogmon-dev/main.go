// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Command ailogmon-dev runs the receiver, evidence chain and declared-profile
// rules in one process for local development. Events and findings are
// written to stdout as JSON lines.
//
//	ailogmon-dev -addr :4318 -tenant dev -key devkey -profiles examples/profiles
//
// Point an agent's OTLP exporter at http://localhost:4318 with header
// "Authorization: Bearer devkey".
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pipeline"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/receiver"
)

type stdoutSink struct {
	mu     sync.Mutex
	enc    *json.Encoder
	events bool
}

func (s *stdoutSink) Event(e event.Event) {
	if !s.events {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.enc.Encode(map[string]any{"type": "event", "event": e})
}

func (s *stdoutSink) Finding(f detect.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.enc.Encode(map[string]any{"type": "finding", "finding": f})
}

func main() {
	addr := flag.String("addr", "127.0.0.1:4318", "listen address")
	tenant := flag.String("tenant", "dev", "tenant ID for the API key")
	key := flag.String("key", "", "API key (required)")
	dir := flag.String("profiles", "examples/profiles", "directory of declared profile JSON files")
	events := flag.Bool("events", false, "also print every normalized event")
	flag.Parse()
	if *key == "" {
		log.Fatal("-key is required")
	}

	store := profile.NewStore()
	n, err := store.LoadDir(*tenant, *dir)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("loaded %d declared profiles from %s", n, *dir)

	p := &pipeline.Pipeline{
		Chain:    evidence.NewChain(),
		Detector: detect.New(store),
		Sink:     &stdoutSink{enc: json.NewEncoder(os.Stdout), events: *events},
	}
	r := &receiver.Receiver{Keys: map[string]string{*key: *tenant}, Traces: p.Traces}
	srv := &http.Server{Addr: *addr, Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("OTLP/HTTP receiver listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
