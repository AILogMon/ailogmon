// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package mapping turns OTLP spans into normalized events. Generic OTel GenAI
// and ailogmon.* attributes are read for every source; platform-specific
// enrichment (AgentCore first) fills gaps from resource attributes.
package mapping

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/redact"
)

// Attribute keys from OTel conventions and the draft AILogMon schema spec.
const (
	AttrOperation    = "gen_ai.operation.name"
	AttrAgentID      = "gen_ai.agent.id"
	AttrAgentName    = "gen_ai.agent.name"
	AttrAgentVersion = "gen_ai.agent.version"
	AttrConversation = "gen_ai.conversation.id"
	AttrToolName     = "gen_ai.tool.name"
	AttrToolCallID   = "gen_ai.tool.call.id"
	AttrErrorType    = "error.type"
	AttrSessionID    = "session.id" // set by ADOT from baggage on AgentCore
	// AttrArgsPrefix marks categorical argument facts (ailogmon.args.<name>).
	AttrArgsPrefix    = "ailogmon.args."
	AttrPrincipalID   = "ailogmon.principal.id"
	AttrPrincipalType = "ailogmon.principal.type"
	AttrDelegation    = "ailogmon.delegation.chain"
	AttrResourceURI   = "ailogmon.resource.uri"
	AttrResourceAct   = "ailogmon.resource.action"
	AttrDataClass     = "ailogmon.data.class"
	AttrAuthzDecision = "ailogmon.authz.decision"
	AttrAuthzEffect   = "ailogmon.authz.effect"
	AttrAuthzPolicy   = "ailogmon.authz.policy_id"
	AttrObjectiveHash = "ailogmon.objective.hash"
	AttrObjectiveText = "ailogmon.objective.text"
	AttrDestRelation  = "ailogmon.resource.dest_relation"
	AttrGuardVerdicts = "ailogmon.guard.verdicts"
	AttrRemediation   = "ailogmon.remediation.action"
	AttrOperationExt  = "ailogmon.operation"

	// Resource attributes AgentCore Runtime sets by default.
	ResCloudPlatform   = "cloud.platform"
	ResCloudResourceID = "cloud.resource_id"
	ResCloudRegion     = "cloud.region"
	ResServiceName     = "service.name"
	AttrRuntimeVersion = "aws.agentcore.runtime.version"

	AgentCorePlatformValue = "aws_bedrock_agentcore"
)

// attrs is a flattened view of span attributes over resource attributes.
type attrs struct{ span, res map[string]*commonpb.AnyValue }

func index(kvs []*commonpb.KeyValue) map[string]*commonpb.AnyValue {
	m := make(map[string]*commonpb.AnyValue, len(kvs))
	for _, kv := range kvs {
		m[kv.GetKey()] = kv.GetValue()
	}
	return m
}

// str returns the span attribute, falling back to the resource attribute.
func (a attrs) str(key string) string {
	if v, ok := a.span[key]; ok {
		return anyString(v)
	}
	if v, ok := a.res[key]; ok {
		return anyString(v)
	}
	return ""
}

func (a attrs) list(key string) []string {
	v, ok := a.span[key]
	if !ok {
		v, ok = a.res[key]
	}
	if !ok {
		return nil
	}
	if arr := v.GetArrayValue(); arr != nil {
		out := make([]string, 0, len(arr.GetValues()))
		for _, x := range arr.GetValues() {
			out = append(out, anyString(x))
		}
		return out
	}
	if s := anyString(v); s != "" {
		return []string{s}
	}
	return nil
}

func anyString(v *commonpb.AnyValue) string {
	switch x := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		return x.StringValue
	case *commonpb.AnyValue_BoolValue:
		if x.BoolValue {
			return "true"
		}
		return "false"
	case *commonpb.AnyValue_IntValue:
		return strconv.FormatInt(x.IntValue, 10)
	case *commonpb.AnyValue_DoubleValue:
		return strconv.FormatFloat(x.DoubleValue, 'g', -1, 64)
	}
	return ""
}

// Spans maps every span in an OTLP resource-spans batch to events.
func Spans(tenantID string, rss []*tracepb.ResourceSpans, now time.Time) []event.Event {
	var out []event.Event
	for _, rs := range rss {
		res := index(rs.GetResource().GetAttributes())
		for _, ss := range rs.GetScopeSpans() {
			for _, sp := range ss.GetSpans() {
				out = append(out, Span(tenantID, rs.GetResource(), res, sp, now))
			}
		}
	}
	return out
}

// Span maps one span. res is the indexed resource attribute map.
func Span(tenantID string, _ *resourcepb.Resource, res map[string]*commonpb.AnyValue, sp *tracepb.Span, now time.Time) event.Event {
	a := attrs{span: index(sp.GetAttributes()), res: res}
	traceID := hex.EncodeToString(sp.GetTraceId())
	e := event.Event{
		EventID:           traceID + "/" + hex.EncodeToString(sp.GetSpanId()),
		Start:             time.Unix(0, int64(sp.GetStartTimeUnixNano())).UTC(),
		End:               time.Unix(0, int64(sp.GetEndTimeUnixNano())).UTC(),
		TraceID:           traceID,
		SessionID:         a.str(AttrConversation),
		Operation:         a.str(AttrOperation),
		Platform:          event.PlatformSDK,
		AgentID:           a.str(AttrAgentID),
		AgentName:         a.str(AttrAgentName),
		AgentVersion:      a.str(AttrAgentVersion),
		Region:            a.str(ResCloudRegion),
		PrincipalID:       a.str(AttrPrincipalID),
		PrincipalType:     a.str(AttrPrincipalType),
		DelegationChain:   a.list(AttrDelegation),
		ToolName:          a.str(AttrToolName),
		ToolCallID:        a.str(AttrToolCallID),
		ResourceAction:    a.str(AttrResourceAct),
		DestRelation:      a.str(AttrDestRelation),
		DataClass:         a.str(AttrDataClass),
		AuthzDecision:     a.str(AttrAuthzDecision),
		AuthzEffect:       a.str(AttrAuthzEffect),
		AuthzPolicyID:     a.str(AttrAuthzPolicy),
		ErrorType:         a.str(AttrErrorType),
		ObjectiveHash:     a.str(AttrObjectiveHash),
		GuardVerdicts:     a.list(AttrGuardVerdicts),
		RemediationAction: a.str(AttrRemediation),
		TenantID:          tenantID,
		ReceivedAt:        now.UTC(),
	}
	uri := a.str(AttrResourceURI)
	if e.ResourceURI = redact.URI(uri); e.ResourceURI != uri {
		e.RawResourceURI = uri
	}
	for k, v := range a.span {
		if name, ok := strings.CutPrefix(k, AttrArgsPrefix); ok && name != "" {
			if sv := v.GetStringValue(); sv != "" {
				if e.Args == nil {
					e.Args = map[string]string{}
				}
				// Redact before cutting: the patterns do not match a secret
				// that the limit cuts in half.
				red, raw := truncate(redact.Text(sv), maxArgLen), truncate(sv, maxArgLen)
				e.Args[name] = red
				if red != raw {
					if e.RawArgs == nil {
						e.RawArgs = map[string]string{}
					}
					e.RawArgs[name] = raw
				}
			}
		}
	}
	if obj := a.str(AttrObjectiveText); obj != "" {
		// The objective is kept for drift scoring, but only redacted; the
		// hash is taken over the original so that it can still be matched.
		if e.ObjectiveHash == "" {
			e.ObjectiveHash = cryptosuite.Sum([]byte(obj))
		}
		e.ObjectiveText = redact.Text(obj)
	}
	if e.Operation == "" {
		e.Operation = a.str(AttrOperationExt)
	}
	if e.Operation == "" {
		e.Operation = operationFromSpanName(sp.GetName())
	}
	switch sp.GetStatus().GetCode() {
	case tracepb.Status_STATUS_CODE_ERROR:
		e.Outcome = "error"
	case tracepb.Status_STATUS_CODE_OK:
		e.Outcome = "ok"
	default:
		e.Outcome = "unset"
	}

	if a.str(ResCloudPlatform) == AgentCorePlatformValue {
		enrichAgentCore(&e, a)
	}
	validate(&e)
	return e
}

// operationFromSpanName handles frameworks that name spans
// "<operation> <target>" (e.g. "execute_tool get_weather") without
// setting gen_ai.operation.name.
func operationFromSpanName(name string) string {
	op, _, _ := strings.Cut(name, " ")
	switch op {
	case event.OpInvokeAgent, event.OpExecuteTool, event.OpChat, "create_agent", "embeddings", "retrieval":
		return op
	}
	return ""
}

// enrichAgentCore fills identity fields from the resource attributes that
// AgentCore Runtime adds to every span (cloud.platform, cloud.resource_id,
// service.name, cloud.region). Explicit gen_ai.* values always win.
func enrichAgentCore(e *event.Event, a attrs) {
	e.Platform = event.PlatformAgentCore
	// cloud.resource_id holds the runtime endpoint ARN and endpoint name.
	// Its exact layout is not documented, so it is used whole until real
	// records from a design partner show how to split it. It is the
	// platform's word for who the agent is; gen_ai.agent.id is the agent's
	// own, and the detector flags a mismatch.
	e.PlatformAgentID = a.str(ResCloudResourceID)
	if e.AgentID == "" {
		e.AgentID = e.PlatformAgentID
	}
	if e.AgentName == "" {
		// service.name defaults to <agent-name>.<endpoint-name>.
		svc := a.str(ResServiceName)
		if name, _, ok := strings.Cut(svc, "."); ok {
			svc = name
		}
		e.AgentName = svc
	}
	if e.AgentVersion == "" {
		e.AgentVersion = a.str(AttrRuntimeVersion)
	}
	if e.SessionID == "" {
		e.SessionID = a.str(AttrSessionID)
	}
}

// validate records missing required fields instead of dropping the event
// (ADR-001: tag schema_incomplete, keep the event).
func validate(e *event.Event) {
	if e.AgentID == "" {
		e.SchemaIssues = append(e.SchemaIssues, "missing agent_id")
	}
	if e.Operation == "" {
		e.SchemaIssues = append(e.SchemaIssues, "missing operation")
	}
	if e.Operation == event.OpExecuteTool && e.ToolName == "" {
		e.SchemaIssues = append(e.SchemaIssues, "tool call without tool_name")
	}
}

const maxArgLen = event.MaxArgLen

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
