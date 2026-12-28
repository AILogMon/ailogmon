// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package otlpfile decodes OTLP trace data from JSON and protobuf, in the
// forms OpenTelemetry tools write it:
//
//   - OTLP/JSON, one request or TracesData per line (OTel Collector file
//     exporter, format: json) or one document per file;
//   - OTLP protobuf, 4-byte big-endian length-prefixed messages (Collector
//     file exporter, format: proto) or one message per file;
//   - AWS CloudWatch aws/spans records (one span per line), or AWS CLI
//     log-event output that holds them.
//
// OTLP/JSON writes trace and span IDs as hex, which protojson does not
// accept for bytes fields, so IDs are converted before decoding.
package otlpfile

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const maxMessage = 64 << 20

// AWSBatch is the most CloudWatch span records gathered into one request, so
// a large export is neither held whole nor sent as one huge request.
var AWSBatch = 1000

var idKeys = map[string]bool{"traceId": true, "spanId": true, "parentSpanId": true, "trace_id": true, "span_id": true, "parent_span_id": true}

// fixIDs rewrites hex IDs to base64 in place, recursively.
func fixIDs(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && idKeys[k] {
				if s == "" {
					continue
				}
				b, err := hex.DecodeString(s)
				if err != nil {
					return fmt.Errorf("%s %q is not hex", k, s)
				}
				x[k] = base64.StdEncoding.EncodeToString(b)
				continue
			}
			if err := fixIDs(val); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := fixIDs(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeJSON decodes one OTLP/JSON trace export request (or TracesData).
// Records with no resourceSpans (logs or metrics) decode to an empty request.
func DecodeJSON(b []byte) (*coltracepb.ExportTraceServiceRequest, error) {
	var generic any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&generic); err != nil {
		return nil, err
	}
	if err := fixIDs(generic); err != nil {
		return nil, err
	}
	fixed, err := json.Marshal(generic)
	if err != nil {
		return nil, err
	}
	var req coltracepb.ExportTraceServiceRequest
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(fixed, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// ReadFile calls fn for each trace export request in the file.
func ReadFile(path string, fn func(*coltracepb.ExportTraceServiceRequest) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	all, err := io.ReadAll(io.LimitReader(f, 1<<30))
	if err != nil {
		return err
	}
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".ndjson"):
		return readJSON(all, fn)
	case strings.HasSuffix(lower, ".pb") || strings.HasSuffix(lower, ".proto") || strings.HasSuffix(lower, ".bin"):
		return readProto(all, fn)
	}
	// Unknown extension: JSON if it parses as JSON, else protobuf.
	if t := bytes.TrimSpace(all); len(t) > 0 && t[0] == '{' {
		if err := readJSON(all, func(*coltracepb.ExportTraceServiceRequest) error { return nil }); err == nil {
			return readJSON(all, fn)
		}
	}
	return readProto(all, fn)
}

func readJSON(all []byte, fn func(*coltracepb.ExportTraceServiceRequest) error) error {
	// One document per line (file exporter), or one pretty-printed document.
	lines := bytes.Split(all, []byte("\n"))
	perLine := true
	for _, l := range lines {
		l = bytes.TrimSpace(l)
		if len(l) > 0 && !json.Valid(l) {
			perLine = false
			break
		}
	}
	if !perLine {
		lines = [][]byte{all}
	}
	var aws []*AWSSpan
	add := func(sp *AWSSpan) error {
		aws = append(aws, sp)
		if len(aws) < AWSBatch {
			return nil
		}
		req := &coltracepb.ExportTraceServiceRequest{ResourceSpans: GroupAWSSpans(aws)}
		aws = nil
		return fn(req)
	}
	for i, l := range lines {
		l = bytes.TrimSpace(l)
		if len(l) == 0 {
			continue
		}
		// CloudWatch aws/spans records, one per line, or the output of
		// "aws logs filter-log-events" / "get-log-events" holding them.
		if IsAWSSpan(l) {
			s, err := DecodeAWSSpan(l)
			if err != nil {
				return fmt.Errorf("record %d: %w", i+1, err)
			}
			if err := add(s); err != nil {
				return err
			}
			continue
		}
		if msgs, ok := logEventMessages(l); ok {
			for j, m := range msgs {
				if !IsAWSSpan([]byte(m)) {
					continue
				}
				s, err := DecodeAWSSpan([]byte(m))
				if err != nil {
					return fmt.Errorf("record %d, event %d: %w", i+1, j+1, err)
				}
				if err := add(s); err != nil {
					return err
				}
			}
			continue
		}
		req, err := DecodeJSON(l)
		if err != nil {
			return fmt.Errorf("record %d: %w", i+1, err)
		}
		if len(req.GetResourceSpans()) == 0 {
			continue
		}
		if err := fn(req); err != nil {
			return err
		}
	}
	if len(aws) > 0 {
		return fn(&coltracepb.ExportTraceServiceRequest{ResourceSpans: GroupAWSSpans(aws)})
	}
	return nil
}

// logEventMessages returns the messages of a CloudWatch Logs API response
// ({"events": [{"message": "..."}]}), as the AWS CLI prints it.
func logEventMessages(b []byte) ([]string, bool) {
	var r struct {
		Events []struct {
			Message *string `json:"message"`
		} `json:"events"`
	}
	if json.Unmarshal(b, &r) != nil || len(r.Events) == 0 || r.Events[0].Message == nil {
		return nil, false
	}
	out := make([]string, 0, len(r.Events))
	for _, e := range r.Events {
		if e.Message != nil {
			out = append(out, *e.Message)
		}
	}
	return out, true
}

func readProto(all []byte, fn func(*coltracepb.ExportTraceServiceRequest) error) error {
	if msgs, ok := splitLengthPrefixed(all); ok {
		for i, m := range msgs {
			var req coltracepb.ExportTraceServiceRequest
			if err := proto.Unmarshal(m, &req); err != nil {
				return fmt.Errorf("message %d: %w", i+1, err)
			}
			if err := fn(&req); err != nil {
				return err
			}
		}
		return nil
	}
	var req coltracepb.ExportTraceServiceRequest
	if err := proto.Unmarshal(all, &req); err != nil {
		return fmt.Errorf("not OTLP JSON, length-prefixed or plain OTLP protobuf: %w", err)
	}
	return fn(&req)
}

// splitLengthPrefixed reports whether b is exactly a sequence of 4-byte
// big-endian length-prefixed messages.
func splitLengthPrefixed(b []byte) ([][]byte, bool) {
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(b[:4])
		if n == 0 || n > maxMessage || int(n) > len(b)-4 {
			return nil, false
		}
		out = append(out, b[4:4+n])
		b = b[4+n:]
	}
	return out, len(out) > 0
}
