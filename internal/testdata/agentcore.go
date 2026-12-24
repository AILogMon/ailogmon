// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package testdata builds OTLP spans shaped like AgentCore Runtime output.
// They are synthetic: the resource attributes follow AWS's documented
// defaults, but no real AgentCore record has been captured yet. Replace
// with recorded fixtures once a design partner shares one.
package testdata

import (
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
)

const (
	AgentARN = "arn:aws:bedrock-agentcore:ap-southeast-1:111122223333:runtime/claims_triage-AbCdEf1234"
	Session  = "a1b2c3d4-5678-90ab-cdef-EXAMPLEaaaaa"
)

func S(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}}
}

// AgentCoreResource mirrors the attributes AgentCore Runtime sets by default.
func AgentCoreResource() *resourcepb.Resource {
	return &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
		S("service.name", "claims_triage.DEFAULT"),
		S("cloud.provider", "aws"),
		S("cloud.platform", "aws_bedrock_agentcore"),
		S("cloud.region", "ap-southeast-1"),
		S("cloud.resource_id", AgentARN),
		S("deployment.environment.name", "bedrock-agentcore:default"),
	}}
}

// ToolSpan is an execute_tool span as Strands-style frameworks emit it.
func ToolSpan(spanID byte, tool string, extra ...*commonpb.KeyValue) *tracepb.Span {
	attrs := append([]*commonpb.KeyValue{
		S("gen_ai.operation.name", "execute_tool"),
		S("gen_ai.tool.name", tool),
		S("session.id", Session),
		S("aws.agentcore.runtime.version", "1.4.0"),
	}, extra...)
	return &tracepb.Span{
		TraceId:           []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanId:            []byte{0, 0, 0, 0, 0, 0, 0, spanID},
		Name:              "execute_tool " + tool,
		StartTimeUnixNano: 1_765_000_000_000_000_000 + uint64(spanID)*1_000_000,
		EndTimeUnixNano:   1_765_000_000_000_000_000 + uint64(spanID)*1_000_000 + 500_000,
		Attributes:        attrs,
		Status:            &tracepb.Status{Code: tracepb.Status_STATUS_CODE_OK},
	}
}

func Batch(spans ...*tracepb.Span) []*tracepb.ResourceSpans {
	return []*tracepb.ResourceSpans{{
		Resource:   AgentCoreResource(),
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: spans}},
	}}
}
