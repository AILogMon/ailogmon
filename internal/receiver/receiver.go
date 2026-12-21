// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package receiver is the OTLP/HTTP trace receiver (ADR-001). It accepts
// binary protobuf and OTLP/JSON on POST /v1/traces, and OTLP/gRPC through
// GRPCServer. The tenant comes from the API key, never from the payload.
package receiver

import (
	"compress/gzip"
	"crypto/subtle"
	"io"
	"net/http"
	"strings"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/otlpfile"
)

const maxBody = 8 << 20 // 8 MiB per export request

// TraceHandler processes a decoded export request for a tenant.
type TraceHandler func(tenantID string, rss []*tracepb.ResourceSpans) error

type Receiver struct {
	// Keys maps API key to tenant ID.
	Keys   map[string]string
	Traces TraceHandler
}

func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/traces", r.traces)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

func (r *Receiver) tenant(req *http.Request) (string, bool) {
	return r.tenantForKey(req.Header.Get("X-AILogMon-Key"), req.Header.Get("Authorization"))
}

func (r *Receiver) tenantForKey(key, auth string) (string, bool) {
	if key == "" && strings.HasPrefix(auth, "Bearer ") {
		key = strings.TrimPrefix(auth, "Bearer ")
	}
	if key == "" {
		return "", false
	}
	for k, t := range r.Keys {
		if subtle.ConstantTimeCompare([]byte(k), []byte(key)) == 1 {
			return t, true
		}
	}
	return "", false
}

func (r *Receiver) traces(w http.ResponseWriter, req *http.Request) {
	tenant, ok := r.tenant(req)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ct, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";")
	ct = strings.TrimSpace(ct)
	if ct != "application/x-protobuf" && ct != "application/json" {
		http.Error(w, "use application/x-protobuf or application/json", http.StatusUnsupportedMediaType)
		return
	}
	var body io.Reader = http.MaxBytesReader(w, req.Body, maxBody)
	if req.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "bad gzip body", http.StatusBadRequest)
			return
		}
		defer gz.Close()
		body = io.LimitReader(gz, 4*maxBody)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	msg := &coltracepb.ExportTraceServiceRequest{}
	if ct == "application/json" {
		m, err := otlpfile.DecodeJSON(raw)
		if err != nil {
			http.Error(w, "bad OTLP JSON", http.StatusBadRequest)
			return
		}
		msg = m
	} else if err := proto.Unmarshal(raw, msg); err != nil {
		http.Error(w, "bad protobuf", http.StatusBadRequest)
		return
	}
	if err := r.Traces(tenant, msg.GetResourceSpans()); err != nil {
		http.Error(w, "processing failed", http.StatusServiceUnavailable)
		return
	}
	if ct == "application/json" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
		return
	}
	out, _ := proto.Marshal(&coltracepb.ExportTraceServiceResponse{})
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(out)
}
