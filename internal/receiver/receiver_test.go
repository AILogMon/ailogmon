// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package receiver_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pipeline"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/receiver"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

type sink struct {
	events   []event.Event
	findings []detect.Finding
}

func (s *sink) Event(e event.Event)      { s.events = append(s.events, e) }
func (s *sink) Finding(f detect.Finding) { s.findings = append(s.findings, f) }

func setup(t *testing.T) (*httptest.Server, *sink) {
	t.Helper()
	st := profile.NewStore()
	if _, err := st.LoadDir("dev", "../../examples/profiles"); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	p := &pipeline.Pipeline{Chain: evidence.NewChain(), Detector: detect.New(st), Sink: s}
	r := &receiver.Receiver{Keys: map[string]string{"k1": "dev"}, Traces: p.Traces}
	srv := httptest.NewServer(r.Handler())
	t.Cleanup(srv.Close)
	return srv, s
}

func post(t *testing.T, url, key, ct string, body []byte) int {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/v1/traces", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestEndToEndAgentCoreSession(t *testing.T) {
	srv, s := setup(t)
	req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(
		td.ToolSpan(1, "claims_db_read"),
		td.ToolSpan(2, "queue_assign"),
		td.ToolSpan(3, "email_send",
			td.S("ailogmon.resource.action", "send"),
			td.S("ailogmon.resource.uri", "mailto:x@gmail.com"),
			td.S("ailogmon.data.class", "confidential")),
	)}
	body, _ := proto.Marshal(req)
	if code := post(t, srv.URL, "k1", "application/x-protobuf", body); code != 200 {
		t.Fatalf("status %d", code)
	}
	if len(s.events) != 3 {
		t.Fatalf("got %d events", len(s.events))
	}
	if i := evidence.Verify(s.events); i != -1 {
		t.Fatalf("evidence chain broken at %d", i)
	}
	got := map[string]int{}
	for _, f := range s.findings {
		got[f.Rule]++
		if f.EventHash == "" {
			t.Errorf("finding %s has no evidence hash", f.Rule)
		}
	}
	want := map[string]int{"first_seen_tool": 2, "undeclared_tool": 1, "undeclared_data_class": 1, "undeclared_egress": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
}

func TestAuthAndContentType(t *testing.T) {
	srv, _ := setup(t)
	body, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{})
	if code := post(t, srv.URL, "", "application/x-protobuf", body); code != 401 {
		t.Errorf("no key: %d", code)
	}
	if code := post(t, srv.URL, "wrong", "application/x-protobuf", body); code != 401 {
		t.Errorf("wrong key: %d", code)
	}
	if code := post(t, srv.URL, "k1", "application/json", []byte("{}")); code != 415 {
		t.Errorf("json: %d", code)
	}
	if code := post(t, srv.URL, "k1", "application/x-protobuf", []byte{0xff, 0xff}); code != 400 {
		t.Errorf("garbage: %d", code)
	}
}
