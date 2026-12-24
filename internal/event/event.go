// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package event defines the normalized event record that every source is
// mapped to before detection. Field names follow the taxonomy's 14 minimum
// fields; attribute names follow the draft schema spec v0.1.
package event

import "time"

// Platform identifies where an agent runs. Values match the schema spec's
// declared-profile platform enum.
type Platform string

const (
	PlatformAgentCore     Platform = "agentcore"
	PlatformCopilotStudio Platform = "copilot_studio"
	PlatformSDK           Platform = "sdk"
	PlatformOther         Platform = "other"
)

// Event is one agent action (agent run, model call, tool call, ...).
type Event struct {
	// 1. Event ID and timestamp
	EventID string    `json:"event_id"` // trace_id/span_id, hex
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`

	// 2. Correlation and session ID
	TraceID   string `json:"trace_id"`
	SessionID string `json:"session_id,omitempty"`

	// 3. Operation type (gen_ai.operation.name, or ailogmon.operation)
	Operation string `json:"operation"`

	// 4. Agent identity and version
	Platform     Platform `json:"platform"`
	AgentID      string   `json:"agent_id"`
	AgentName    string   `json:"agent_name,omitempty"`
	AgentVersion string   `json:"agent_version,omitempty"`
	// PlatformAgentID is the identity the hosting platform asserts (for
	// AgentCore, cloud.resource_id), kept apart from the self-declared
	// gen_ai.agent.id so a mismatch can be flagged.
	PlatformAgentID string `json:"platform_agent_id,omitempty"`
	Region          string `json:"region,omitempty"`

	// 5. Delegated principal
	PrincipalID   string `json:"principal_id,omitempty"`
	PrincipalType string `json:"principal_type,omitempty"`

	// 6. Delegation chain
	DelegationChain []string `json:"delegation_chain,omitempty"`

	// 7. Resource or tool
	ToolName   string `json:"tool_name,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	// ResourceURI is redacted (redact.URI). Use it for output, and RawURI for
	// decisions: a redacted URI can name another destination.
	ResourceURI string `json:"resource_uri,omitempty"`
	// RawResourceURI holds the original if redaction changed it. It is only for
	// detection, in memory: it must not be encoded, logged or stored.
	RawResourceURI string `json:"-"`
	ResourceAction string `json:"resource_action,omitempty"`
	// DestRelation says who a send goes to, relative to the request:
	// "principal" (the requester's own address on record), "internal" or
	// "external". Set by the agent SDK or connector when it knows.
	DestRelation string `json:"dest_relation,omitempty"`

	// Args holds categorical facts about the tool call's arguments, set by
	// the agent SDK as ailogmon.args.<name> (for example args.scope=anyone or
	// args.class=delete_without_where). Nothing makes an SDK send only
	// categories, so each value is redacted, then cut to MaxArgLen bytes.
	Args map[string]string `json:"args,omitempty"`
	// RawArgs holds the original value, cut to MaxArgLen bytes, of each
	// argument that redaction changed. It is only for the baseline learner to
	// compare, in memory: it must not be encoded, logged or stored.
	RawArgs map[string]string `json:"-"`

	// 8. Data classification
	DataClass string `json:"data_class,omitempty"`

	// 9. Authorization decision and observed effect
	AuthzDecision string `json:"authz_decision,omitempty"` // allow, deny, not_evaluated
	AuthzEffect   string `json:"authz_effect,omitempty"`   // occurred, not_occurred, unknown
	AuthzPolicyID string `json:"authz_policy_id,omitempty"`

	// 10. Outcome
	Outcome   string `json:"outcome"` // ok, error, unset
	ErrorType string `json:"error_type,omitempty"`

	// 11. Stated objective (hash only; text is opt-in)
	ObjectiveHash string `json:"objective_hash,omitempty"`
	// ObjectiveText is stored redacted (PD decision, 2026-12-17).
	ObjectiveText string `json:"objective_text,omitempty"`

	// 12. Guardrail and posture verdicts (raw attribute values for now)
	GuardVerdicts []string `json:"guard_verdicts,omitempty"`

	// 13. Remediation events
	RemediationAction string `json:"remediation_action,omitempty"`

	// 14. Integrity chain, set by the evidence package at ingest
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`

	// Ingest metadata, never set by the agent.
	TenantID     string    `json:"tenant_id"`
	ReceivedAt   time.Time `json:"received_at"`
	SchemaIssues []string  `json:"schema_issues,omitempty"`
}

// RawURI returns the resource URI as it arrived. It must not reach any output.
func (e *Event) RawURI() string {
	if e.RawResourceURI != "" {
		return e.RawResourceURI
	}
	return e.ResourceURI
}

// MaxArgLen bounds argument facts, in bytes: they are categories, not content.
const MaxArgLen = 64

// Operation names used by the rules (OTel GenAI values).
const (
	OpInvokeAgent = "invoke_agent"
	OpExecuteTool = "execute_tool"
	OpChat        = "chat"
)

// outbound actions carry data out of the agent.
var outbound = map[string]bool{"send": true, "write": true, "share": true, "post": true, "upload": true, "publish": true}

// IsOutbound reports whether an action carries data out of the agent.
func IsOutbound(action string) bool { return outbound[action] }
