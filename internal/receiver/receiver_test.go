// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package receiver_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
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
	if code := post(t, srv.URL, "k1", "text/plain", []byte("{}")); code != 415 {
		t.Errorf("text/plain: %d", code)
	}
	if code := post(t, srv.URL, "k1", "application/json", []byte("{not json")); code != 400 {
		t.Errorf("bad json: %d", code)
	}
	if code := post(t, srv.URL, "k1", "application/x-protobuf", []byte{0xff, 0xff}); code != 400 {
		t.Errorf("garbage: %d", code)
	}
}

func TestOTLPJSON(t *testing.T) {
	srv, s := setup(t)
	body := []byte(`{"resourceSpans":[{"resource":{"attributes":[{"key":"cloud.platform","value":{"stringValue":"aws_bedrock_agentcore"}},{"key":"cloud.resource_id","value":{"stringValue":"` + td.AgentARN + `"}}]},"scopeSpans":[{"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"execute_tool email_send","startTimeUnixNano":"1765000000000000000","endTimeUnixNano":"1765000000500000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"email_send"}},{"key":"aws.agentcore.runtime.version","value":{"stringValue":"1.4.0"}}]}]}]}]}`)
	if code := post(t, srv.URL, "k1", "application/json", body); code != 200 {
		t.Fatalf("status %d", code)
	}
	if len(s.events) != 1 || s.events[0].TraceID != "5b8efff798038103d269b633813fc60c" {
		t.Fatalf("events: %+v", s.events)
	}
	if len(s.findings) != 1 || s.findings[0].Rule != "undeclared_tool" {
		t.Fatalf("findings: %+v", s.findings)
	}
}

func TestGRPC(t *testing.T) {
	st := profile.NewStore()
	_, _ = st.LoadDir("dev", "../../examples/profiles")
	s := &sink{}
	p := &pipeline.Pipeline{Chain: evidence.NewChain(), Detector: detect.New(st), Sink: s}
	r := &receiver.Receiver{Keys: map[string]string{"k1": "dev"}, Traces: p.Traces}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := r.GRPCServer()
	go gs.Serve(lis)
	defer gs.Stop()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := coltracepb.NewTraceServiceClient(conn)
	req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(1, "email_send"))}
	if _, err := c.Export(context.Background(), req); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("no key: want Unauthenticated, got %v", err)
	}
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer k1")
	// gzip, as the OpenTelemetry Collector sends by default.
	if _, err := c.Export(ctx, req, grpc.UseCompressor(gzip.Name)); err != nil {
		t.Fatal(err)
	}
	if len(s.findings) != 1 || s.findings[0].Rule != "undeclared_tool" {
		t.Fatalf("findings: %+v", s.findings)
	}
}

// Post-merge review of PR 3: a resent batch is not recorded twice, and a
// late event for an idle-closed session is still checked.
func TestRetryAndLateEvent(t *testing.T) {
	st := profile.NewStore()
	if _, err := st.LoadDir("dev", "../../examples/profiles"); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	chain := evidence.NewChain()
	p := &pipeline.Pipeline{Chain: chain, Detector: detect.New(st), Sink: s}
	r := &receiver.Receiver{Keys: map[string]string{"k1": "dev"}, Traces: p.Traces}
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	body, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(1, "email_send"))})
	for i := 0; i < 2; i++ {
		if code := post(t, srv.URL, "k1", "application/x-protobuf", body); code != 200 {
			t.Fatalf("post %d: %d", i, code)
		}
	}
	if len(s.events) != 1 || len(s.findings) != 1 {
		t.Fatalf("retry recorded twice: %d events, %d findings", len(s.events), len(s.findings))
	}
	if _, err := chain.CloseIdle(0, s.events[0].ReceivedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	late, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(2, "shell_exec"))})
	if code := post(t, srv.URL, "k1", "application/x-protobuf", late); code != 200 {
		t.Fatalf("late event: %d", code)
	}
	if len(s.findings) != 2 || s.findings[1].Rule != "undeclared_tool" {
		t.Fatalf("late event not checked: %+v", s.findings)
	}
}
