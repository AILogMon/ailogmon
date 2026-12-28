// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package otlpfile

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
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

const awsSpanLine = `{"name":"execute_tool email_send","kind":"INTERNAL","traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"3c6a721a5681ee00","parentSpanId":"b32ae34fe3bc92ee","startTimeUnixNano":1795535762924000000,"endTimeUnixNano":1795535772054000000,"status":{"code":"ERROR","message":"x"},"attributes":{"gen_ai.tool.name":"email_send","latency_ms":9129,"ratio":0.5,"ok":true,"tags":["a","b"],"nested":{"k":"v"}},"resource":{"attributes":{"cloud.platform":"aws_bedrock_agentcore","service.name":"a.DEFAULT"}},"scope":{"name":"strands","version":"1.0"},"events":[{"name":"exception","timeUnixNano":1795535762924000001,"attributes":{"exception.type":"Timeout"}}]}`

func TestAWSSpanLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "spans.jsonl")
	if err := os.WriteFile(p, []byte(awsSpanLine+"\n"+awsSpanLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var reqs []*coltracepb.ExportTraceServiceRequest
	if err := ReadFile(p, func(r *coltracepb.ExportTraceServiceRequest) error { reqs = append(reqs, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || len(reqs[0].ResourceSpans) != 1 || len(reqs[0].ResourceSpans[0].ScopeSpans[0].Spans) != 2 {
		t.Fatalf("grouping: %v", reqs)
	}
	sp := reqs[0].ResourceSpans[0].ScopeSpans[0].Spans[0]
	if sp.Name != "execute_tool email_send" || len(sp.TraceId) != 16 || len(sp.ParentSpanId) != 8 ||
		sp.StartTimeUnixNano != 1795535762924000000 || sp.Status.GetCode() != tracepb.Status_STATUS_CODE_ERROR ||
		sp.Kind != tracepb.Span_SPAN_KIND_INTERNAL || len(sp.Events) != 1 {
		t.Fatalf("span: %v", sp)
	}
	vals := map[string]*commonpb.AnyValue{}
	for _, kv := range sp.Attributes {
		vals[kv.Key] = kv.Value
	}
	if vals["latency_ms"].GetIntValue() != 9129 || vals["ratio"].GetDoubleValue() != 0.5 || !vals["ok"].GetBoolValue() ||
		len(vals["tags"].GetArrayValue().GetValues()) != 2 || vals["nested"].GetStringValue() != `{"k":"v"}` {
		t.Fatalf("attributes: %v", vals)
	}
}

func TestAWSCLIOutput(t *testing.T) {
	quoted, _ := json.Marshal(awsSpanLine)
	doc := `{"events":[{"logStreamName":"default","timestamp":1,"message":` + string(quoted) + `,"eventId":"1"},{"message":"not a span"}],"searchedLogStreams":[]}`
	p := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := ReadFile(p, func(r *coltracepb.ExportTraceServiceRequest) error {
		n += len(r.ResourceSpans[0].ScopeSpans[0].Spans)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("spans %d", n)
	}
}

// Review of PR 6: a large aws/spans export must go out in bounded batches,
// not as one request holding every span.
func TestAWSSpansBatched(t *testing.T) {
	defer func(n int) { AWSBatch = n }(AWSBatch)
	AWSBatch = 2
	var b strings.Builder
	for i := 0; i < 5; i++ {
		b.WriteString(awsSpanLine + "\n")
	}
	p := filepath.Join(t.TempDir(), "spans.jsonl")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	if err := ReadFile(p, func(r *coltracepb.ExportTraceServiceRequest) error {
		sizes = append(sizes, len(r.ResourceSpans[0].ScopeSpans[0].Spans))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sizes) != "[2 2 1]" {
		t.Fatalf("batches %v", sizes)
	}
}
