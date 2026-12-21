// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package otlpfile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	td "github.com/AILogMon/ailogmon/internal/testdata"
)

// A line as the OTel Collector file exporter writes it (format: json).
const line = `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"weather-agent"}}]},"scopeSpans":[{"scope":{"name":"strands"},"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","parentSpanId":"eee19b7ec3c1b173","name":"execute_tool get_weather","kind":1,"startTimeUnixNano":"1765000000000000000","endTimeUnixNano":"1765000000500000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"get_weather"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"42"}}],"status":{"code":1}}]}]}]}`

func count(t *testing.T, path string) int {
	t.Helper()
	n := 0
	err := ReadFile(path, func(r *coltracepb.ExportTraceServiceRequest) error {
		for _, rs := range r.GetResourceSpans() {
			for _, ss := range rs.GetScopeSpans() {
				n += len(ss.GetSpans())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestJSONLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "traces.json")
	// Two trace lines and one metrics line, which is skipped.
	data := line + "\n" + line + "\n" + `{"resourceMetrics":[]}` + "\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := count(t, p); n != 2 {
		t.Fatalf("got %d spans, want 2", n)
	}
	req, _ := DecodeJSON([]byte(line))
	sp := req.ResourceSpans[0].ScopeSpans[0].Spans[0]
	if len(sp.TraceId) != 16 || sp.TraceId[0] != 0x5b || len(sp.SpanId) != 8 {
		t.Fatalf("hex IDs not decoded: %x %x", sp.TraceId, sp.SpanId)
	}
}

func TestLengthPrefixedProto(t *testing.T) {
	msg, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(1, "a"), td.ToolSpan(2, "b"))})
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(msg)))
		buf = append(buf, msg...)
	}
	p := filepath.Join(t.TempDir(), "traces.pb")
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := count(t, p); n != 6 {
		t.Fatalf("got %d spans, want 6", n)
	}
}

func TestPlainProto(t *testing.T) {
	msg, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(1, "a"))})
	p := filepath.Join(t.TempDir(), "one.pb")
	_ = os.WriteFile(p, msg, 0o600)
	if n := count(t, p); n != 1 {
		t.Fatalf("got %d spans, want 1", n)
	}
}

func TestBadHex(t *testing.T) {
	if _, err := DecodeJSON([]byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"zz"}]}]}]}`)); err == nil {
		t.Fatal("want error for non-hex trace ID")
	}
}

func TestNoExtension(t *testing.T) {
	dir := t.TempDir()
	msg, _ := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(td.ToolSpan(1, "a"))})
	pb := filepath.Join(dir, "export-proto")
	js := filepath.Join(dir, "export-json")
	_ = os.WriteFile(pb, msg, 0o600)
	_ = os.WriteFile(js, []byte(line+"\n"), 0o600)
	if n := count(t, pb); n != 1 {
		t.Fatalf("proto: got %d", n)
	}
	if n := count(t, js); n != 1 {
		t.Fatalf("json: got %d", n)
	}
}
