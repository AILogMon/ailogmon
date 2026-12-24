// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package otlpfile

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

// AWS CloudWatch writes one span per log event in the aws/spans log group
// (Transaction Search), which is where AgentCore Runtime spans land. The
// record is OTLP-like JSON with flat attribute maps:
//
//	{"name": "...", "kind": "SERVER", "traceId": "<hex>", "spanId": "<hex>",
//	 "parentSpanId": "<hex>", "startTimeUnixNano": 1795..., "endTimeUnixNano": ...,
//	 "status": {"code": "UNSET"}, "attributes": {"k": v, ...},
//	 "resource": {"attributes": {"service.name": "...", ...}},
//	 "scope": {"name": "...", "version": "..."}, "events": [...]}
//
// See https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Transaction-Search.html

type awsSpan struct {
	Name              string      `json:"name"`
	Kind              string      `json:"kind"`
	TraceID           string      `json:"traceId"`
	SpanID            string      `json:"spanId"`
	ParentSpanID      string      `json:"parentSpanId"`
	StartTimeUnixNano json.Number `json:"startTimeUnixNano"`
	EndTimeUnixNano   json.Number `json:"endTimeUnixNano"`
	Status            struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
	Attributes map[string]any `json:"attributes"`
	Resource   struct {
		Attributes map[string]any `json:"attributes"`
	} `json:"resource"`
	Scope struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"scope"`
	Events []struct {
		Name         string         `json:"name"`
		TimeUnixNano json.Number    `json:"timeUnixNano"`
		Attributes   map[string]any `json:"attributes"`
	} `json:"events"`
}

// IsAWSSpan reports whether a JSON record looks like an aws/spans span record
// rather than an OTLP export request or a log record.
//
// Since July 2026 AgentCore writes an agent's spans and its structured logs to
// the same log group. A log record written inside a span carries that span's
// traceId and spanId, so the IDs alone do not make a record a span: only spans
// have a start time.
func IsAWSSpan(b []byte) bool {
	var probe struct {
		TraceID       string          `json:"traceId"`
		SpanID        string          `json:"spanId"`
		Start         json.RawMessage `json:"startTimeUnixNano"`
		ResourceSpans json.RawMessage `json:"resourceSpans"`
	}
	if json.Unmarshal(b, &probe) != nil {
		return false
	}
	return probe.TraceID != "" && probe.SpanID != "" && probe.Start != nil && probe.ResourceSpans == nil
}

// AWSSpan is one decoded aws/spans record.
type AWSSpan struct {
	Resource *resourcepb.Resource
	Scope    *commonpb.InstrumentationScope
	Span     *tracepb.Span
}

// DecodeAWSSpan decodes one aws/spans log event message.
func DecodeAWSSpan(b []byte) (*AWSSpan, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var r awsSpan
	if err := d.Decode(&r); err != nil {
		return nil, err
	}
	tid, err := hexID(r.TraceID, 16)
	if err != nil {
		return nil, fmt.Errorf("traceId: %w", err)
	}
	sid, err := hexID(r.SpanID, 8)
	if err != nil {
		return nil, fmt.Errorf("spanId: %w", err)
	}
	var pid []byte
	if r.ParentSpanID != "" {
		if pid, err = hexID(r.ParentSpanID, 8); err != nil {
			return nil, fmt.Errorf("parentSpanId: %w", err)
		}
	}
	sp := &tracepb.Span{
		TraceId:           tid,
		SpanId:            sid,
		ParentSpanId:      pid,
		Name:              r.Name,
		Kind:              spanKind(r.Kind),
		StartTimeUnixNano: nanos(r.StartTimeUnixNano),
		EndTimeUnixNano:   nanos(r.EndTimeUnixNano),
		Attributes:        attrs(r.Attributes),
		Status:            &tracepb.Status{Code: statusCode(r.Status.Code), Message: r.Status.Message},
	}
	for _, e := range r.Events {
		sp.Events = append(sp.Events, &tracepb.Span_Event{Name: e.Name, TimeUnixNano: nanos(e.TimeUnixNano), Attributes: attrs(e.Attributes)})
	}
	return &AWSSpan{
		Resource: &resourcepb.Resource{Attributes: attrs(r.Resource.Attributes)},
		Scope:    &commonpb.InstrumentationScope{Name: r.Scope.Name, Version: r.Scope.Version},
		Span:     sp,
	}, nil
}

// GroupAWSSpans builds OTLP ResourceSpans from decoded records, one entry per
// distinct resource and scope, keeping record order within each.
func GroupAWSSpans(spans []*AWSSpan) []*tracepb.ResourceSpans {
	var out []*tracepb.ResourceSpans
	byKey := map[string]*tracepb.ScopeSpans{}
	resByKey := map[string]*tracepb.ResourceSpans{}
	for _, s := range spans {
		rk := attrKey(s.Resource.GetAttributes())
		rs, ok := resByKey[rk]
		if !ok {
			rs = &tracepb.ResourceSpans{Resource: s.Resource}
			resByKey[rk] = rs
			out = append(out, rs)
		}
		sk := rk + "\x00" + s.Scope.GetName() + "\x00" + s.Scope.GetVersion()
		ss, ok := byKey[sk]
		if !ok {
			ss = &tracepb.ScopeSpans{Scope: s.Scope}
			byKey[sk] = ss
			rs.ScopeSpans = append(rs.ScopeSpans, ss)
		}
		ss.Spans = append(ss.Spans, s.Span)
	}
	return out
}

func attrKey(kvs []*commonpb.KeyValue) string {
	parts := make([]string, 0, len(kvs))
	for _, kv := range kvs {
		parts = append(parts, kv.GetKey()+"="+kv.GetValue().String())
	}
	sort.Strings(parts)
	return cryptosuite.ID([]byte(strings.Join(parts, "\x00")))
}

func hexID(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not hex", s)
	}
	if len(b) != n {
		return nil, fmt.Errorf("%q is %d bytes, want %d", s, len(b), n)
	}
	return b, nil
}

func nanos(n json.Number) uint64 {
	if n == "" {
		return 0
	}
	if u, err := strconv.ParseUint(string(n), 10, 64); err == nil {
		return u
	}
	if f, err := n.Float64(); err == nil && f > 0 {
		return uint64(f)
	}
	return 0
}

func spanKind(k string) tracepb.Span_SpanKind {
	switch strings.TrimPrefix(strings.ToUpper(k), "SPAN_KIND_") {
	case "INTERNAL":
		return tracepb.Span_SPAN_KIND_INTERNAL
	case "SERVER":
		return tracepb.Span_SPAN_KIND_SERVER
	case "CLIENT":
		return tracepb.Span_SPAN_KIND_CLIENT
	case "PRODUCER":
		return tracepb.Span_SPAN_KIND_PRODUCER
	case "CONSUMER":
		return tracepb.Span_SPAN_KIND_CONSUMER
	}
	return tracepb.Span_SPAN_KIND_UNSPECIFIED
}

func statusCode(c string) tracepb.Status_StatusCode {
	switch strings.TrimPrefix(strings.ToUpper(c), "STATUS_CODE_") {
	case "OK":
		return tracepb.Status_STATUS_CODE_OK
	case "ERROR":
		return tracepb.Status_STATUS_CODE_ERROR
	}
	return tracepb.Status_STATUS_CODE_UNSET
}

// attrs converts a flat JSON attribute map, sorted by key for stable output.
func attrs(m map[string]any) []*commonpb.KeyValue {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*commonpb.KeyValue, 0, len(keys))
	for _, k := range keys {
		if v := anyValue(m[k]); v != nil {
			out = append(out, &commonpb.KeyValue{Key: k, Value: v})
		}
	}
	return out
}

func anyValue(v any) *commonpb.AnyValue {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: x}}
	case bool:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: x}}
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: i}}
		}
		f, _ := x.Float64()
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: f}}
	case float64:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: x}}
	case []any:
		arr := &commonpb.ArrayValue{}
		for _, e := range x {
			if ev := anyValue(e); ev != nil {
				arr.Values = append(arr.Values, ev)
			}
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: arr}}
	default:
		// Nested objects are kept as their JSON text.
		b, _ := json.Marshal(x)
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: string(b)}}
	}
}
