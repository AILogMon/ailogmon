// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package cwlogs pulls agent spans from Amazon CloudWatch Logs.
//
// With CloudWatch Transaction Search on, AgentCore Runtime writes every span
// as one log event. Agents created in a Region after it gained the unified
// span destination (July 2026) write them to the "spans" stream of their own
// log group, /aws/bedrock-agentcore/runtimes/<agent_id>-<endpoint_name>, next
// to their structured logs; older agents, and gateways, memory and built-in
// tools, write them to the shared aws/spans log group. The Poller reads new
// events with FilterLogEvents, turns them into OTLP ResourceSpans and hands
// them to the pipeline, exactly as if the agent had sent them over OTLP.
//
// CloudWatch can make an event readable some time after its timestamp, so
// each poll starts Lag before the newest timestamp already read and skips
// event IDs it has seen. The read position is saved to a checkpoint file so a
// restart neither replays nor loses events (within Lag).
package cwlogs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/smithy-go"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/otlpfile"
)

// SharedLogGroup is the log group CloudWatch Transaction Search uses for
// spans that have no log group of their own: AgentCore agents created before
// the unified span destination, gateways, memory and built-in tools, and
// every other X-Ray traced service.
const SharedLogGroup = "aws/spans"

// DefaultLogGroup is kept for callers of earlier versions.
//
// Deprecated: name the log group. New AgentCore agents write spans to
// AgentLogGroup(agentID, endpoint), not here.
const DefaultLogGroup = SharedLogGroup

// AgentLogGroup is the log group an AgentCore Runtime agent created since the
// unified span destination writes its spans and logs to.
func AgentLogGroup(agentID, endpoint string) string {
	return "/aws/bedrock-agentcore/runtimes/" + agentID + "-" + endpoint
}

// DefaultBatchSize is how many spans the Poller hands over at once.
const DefaultBatchSize = 500

// ErrPermanent marks errors that polling again will not fix: a missing log
// group, missing permissions, bad credentials or an unusable checkpoint. Run
// returns them instead of retrying for ever.
var ErrPermanent = errors.New("cloudwatch: permanent error")

// permanentCodes are CloudWatch Logs and STS error codes that do not go away
// by retrying. ExpiredTokenException is left out: refreshed credentials fix it.
var permanentCodes = map[string]bool{
	"ResourceNotFoundException":     true,
	"AccessDeniedException":         true,
	"AccessDenied":                  true,
	"UnauthorizedOperation":         true,
	"UnrecognizedClientException":   true,
	"InvalidClientTokenId":          true,
	"InvalidParameterException":     true,
	"InvalidSignatureException":     true,
	"InvalidOperationException":     true,
	"MissingAuthenticationToken":    true,
	"IncompleteSignature":           true,
	"OptInRequired":                 true,
	"SignatureDoesNotMatch":         true,
	"UnsupportedOperationException": true,
}

func permanent(err error) error {
	var ae smithy.APIError
	if errors.As(err, &ae) && permanentCodes[ae.ErrorCode()] {
		return fmt.Errorf("%w: %w", ErrPermanent, err)
	}
	return err
}

// API is the part of the CloudWatch Logs client the Poller uses.
type API interface {
	FilterLogEvents(ctx context.Context, in *cloudwatchlogs.FilterLogEventsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error)
}

// Poller reads spans from one log group.
type Poller struct {
	Client   API
	LogGroup string
	// Region is the AWS Region of the log group. It is kept in the
	// checkpoint, so a checkpoint is not reused against the same log group
	// name in another Region. Empty skips the check.
	Region string
	// FilterPattern is an optional CloudWatch Logs filter pattern applied
	// server side.
	FilterPattern string
	// All keeps every span. By default only agent spans are kept (see
	// IsAgentSpan): aws/spans also holds spans of every other X-Ray traced
	// service.
	All bool
	// Lookback is how far back the first poll starts when there is no
	// checkpoint.
	Lookback time.Duration
	// Lag is how far back each poll re-reads to catch late events. A span's
	// event can become readable well after its timestamp (for example when
	// it is stamped with the span's start and the span runs long), so keep
	// it above the longest agent span.
	Lag time.Duration
	// Interval between polls in Run.
	Interval time.Duration
	// Checkpoint is the file that keeps the read position; empty keeps it
	// in memory only.
	Checkpoint string
	// Deliver receives each batch of spans.
	Deliver func([]*tracepb.ResourceSpans) error
	// BatchSize is the most spans handed to Deliver at once, so a large
	// backlog is not held in memory. Default DefaultBatchSize.
	BatchSize int
	// Logf reports problems that do not stop polling.
	Logf func(format string, args ...any)
	// MaxRetries is how many polls in a row may fail to deliver the same
	// events before they are skipped (and logged), so one event the pipeline
	// cannot take does not stop all later monitoring. Default 3.
	MaxRetries int
	// Now is the clock (tests).
	Now func() time.Time

	state    *state
	failures int
}

// state is the checkpoint: the newest event timestamp read, and the IDs of
// events read within Lag of it.
type state struct {
	LogGroup string           `json:"log_group"`
	Region   string           `json:"region,omitempty"`
	Newest   int64            `json:"newest_ms"`
	Seen     map[string]int64 `json:"seen"`
}

// Stats describes one poll.
type Stats struct {
	Events  int // log events read
	New     int // events not seen before
	Spans   int // spans delivered
	Skipped int // spans dropped as not agent spans
	Bad     int // messages that were not span records (log records, text)
	Dropped int // spans skipped after MaxRetries failed deliveries
}

func (p *Poller) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Poller) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// load reads the checkpoint once. p.state is set only when it succeeds, so a
// failed load fails every poll instead of silently starting from scratch.
func (p *Poller) load() error {
	if p.state != nil {
		return nil
	}
	fresh := &state{LogGroup: p.LogGroup, Region: p.Region, Seen: map[string]int64{}}
	if p.Checkpoint == "" {
		p.state = fresh
		return nil
	}
	b, err := os.ReadFile(p.Checkpoint)
	if errors.Is(err, os.ErrNotExist) {
		p.state = fresh
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: checkpoint %s: %w", ErrPermanent, p.Checkpoint, err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("%w: checkpoint %s: %w", ErrPermanent, p.Checkpoint, err)
	}
	if s.LogGroup != p.LogGroup {
		return fmt.Errorf("%w: checkpoint %s is for log group %q, not %q", ErrPermanent, p.Checkpoint, s.LogGroup, p.LogGroup)
	}
	if s.Region != "" && p.Region != "" && s.Region != p.Region {
		return fmt.Errorf("%w: checkpoint %s is for Region %s, not %s", ErrPermanent, p.Checkpoint, s.Region, p.Region)
	}
	if s.Region == "" {
		s.Region = p.Region
	}
	if s.Seen == nil {
		s.Seen = map[string]int64{}
	}
	p.state = &s
	return nil
}

func (p *Poller) save() error {
	if p.Checkpoint == "" {
		return nil
	}
	b, err := json.Marshal(p.state)
	if err != nil {
		return err
	}
	tmp := p.Checkpoint + ".tmp"
	if err := os.MkdirAll(filepath.Dir(p.Checkpoint), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, p.Checkpoint)
}

// Poll reads everything new once. Spans are handed over in batches of at
// most BatchSize; each batch delivered is recorded in the checkpoint at once,
// so a failure later in the poll does not deliver it again. The read
// position (Newest) only moves when the whole poll has succeeded, so the
// next poll re-reads anything not yet delivered.
func (p *Poller) Poll(ctx context.Context) (Stats, error) {
	var st Stats
	if err := p.load(); err != nil {
		return st, err
	}
	s := p.state
	lag := p.Lag.Milliseconds()
	start := s.Newest - lag
	if s.Newest == 0 {
		lb := p.Lookback
		if lb == 0 {
			lb = 15 * time.Minute
		}
		start = p.now().Add(-lb).UnixMilli()
	}
	if start < 0 {
		start = 0
	}
	in := &cloudwatchlogs.FilterLogEventsInput{
		LogGroupName: aws.String(p.LogGroup),
		StartTime:    aws.Int64(start),
	}
	if p.FilterPattern != "" {
		in.FilterPattern = aws.String(p.FilterPattern)
	}
	size := p.BatchSize
	if size <= 0 {
		size = DefaultBatchSize
	}
	var spans []*otlpfile.AWSSpan
	newest := s.Newest
	pending := map[string]int64{} // read but not yet committed
	flush := func() error {
		if len(spans) > 0 {
			if err := p.Deliver(otlpfile.GroupAWSSpans(spans)); err != nil {
				max := p.MaxRetries
				if max <= 0 {
					max = 3
				}
				p.failures++
				if p.failures < max {
					// Not committed: these events are read again next poll.
					return err
				}
				p.logf("cloudwatch %s: skipping %d spans after %d failed deliveries: %v", p.LogGroup, len(spans), p.failures, err)
				st.Dropped += len(spans)
			} else {
				st.Spans += len(spans)
			}
			p.failures = 0
		}
		for id, ts := range pending {
			s.Seen[id] = ts
		}
		spans, pending = nil, map[string]int64{}
		return p.save()
	}
	firstBad := ""
	for {
		out, err := p.Client.FilterLogEvents(ctx, in)
		if err != nil {
			return st, permanent(fmt.Errorf("FilterLogEvents %s: %w", p.LogGroup, err))
		}
		for _, e := range out.Events {
			st.Events++
			id, ts := aws.ToString(e.EventId), aws.ToInt64(e.Timestamp)
			if _, ok := s.Seen[id]; ok {
				continue
			}
			if _, ok := pending[id]; ok {
				continue
			}
			pending[id] = ts
			st.New++
			if ts > newest {
				newest = ts
			}
			msg := []byte(aws.ToString(e.Message))
			if !otlpfile.IsAWSSpan(msg) {
				// Log records and text lines share the agent's log
				// group with its spans: expected, so not logged one
				// by one.
				st.Bad++
				if firstBad == "" {
					firstBad = id
				}
				continue
			}
			sp, err := otlpfile.DecodeAWSSpan(msg)
			if err != nil {
				st.Bad++
				p.logf("cloudwatch %s event %s: %v", p.LogGroup, id, err)
				continue
			}
			if !p.All && !IsAgentSpan(sp) {
				st.Skipped++
				continue
			}
			spans = append(spans, sp)
			if len(spans) >= size {
				if err := flush(); err != nil {
					return st, err
				}
			}
		}
		if out.NextToken == nil || aws.ToString(out.NextToken) == aws.ToString(in.NextToken) {
			break
		}
		in.NextToken = out.NextToken
	}
	if err := flush(); err != nil {
		return st, err
	}
	if firstBad != "" && st.Bad > 0 {
		p.logf("cloudwatch %s: %d events were not span records (first: event %s)", p.LogGroup, st.Bad, firstBad)
	}
	// An event stamped in the future (clock skew) must not move the read
	// position past now, or later events would be read only within Lag.
	if now := p.now().UnixMilli(); newest > now {
		newest = now
	}
	if newest > s.Newest {
		s.Newest = newest
	}
	for id, ts := range s.Seen {
		if ts < s.Newest-lag {
			delete(s.Seen, id)
		}
	}
	return st, p.save()
}

// Run polls until ctx is done. It returns nil when ctx ends, and an error
// wrapping ErrPermanent when polling cannot succeed (missing log group,
// access denied, bad checkpoint). Other errors are logged and retried.
func (p *Poller) Run(ctx context.Context) error {
	iv := p.Interval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	for {
		st, err := p.Poll(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrPermanent):
			return fmt.Errorf("cloudwatch %s: %w", p.LogGroup, err)
		case err != nil:
			p.logf("cloudwatch %s: %v", p.LogGroup, err)
		case st.Spans > 0 || st.Dropped > 0:
			p.logf("cloudwatch %s: %d new events, %d agent spans, %d other spans skipped, %d not spans", p.LogGroup, st.New, st.Spans, st.Skipped, st.Bad)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(iv):
		}
	}
}

// agentSpanNames are GenAI semantic-convention operation names that start a
// span name ("execute_tool lookup", "invoke_agent triage").
var agentSpanNames = []string{"execute_tool ", "invoke_agent ", "create_agent ", "invoke_workflow "}

func agentKey(k string) bool {
	return strings.HasPrefix(k, "gen_ai.") || strings.HasPrefix(k, "ailogmon.")
}

// IsAgentSpan reports whether a span comes from an AI agent: an AgentCore
// resource (by platform or by its log group), GenAI or AILogMon attributes on
// the resource or the span, or a GenAI operation span name.
func IsAgentSpan(s *otlpfile.AWSSpan) bool {
	for _, kv := range s.Resource.GetAttributes() {
		k, v := kv.GetKey(), kv.GetValue()
		switch {
		case k == "cloud.platform" && v.GetStringValue() == "aws_bedrock_agentcore":
			return true
		case k == "aws.log.group.names" && strings.Contains(v.GetStringValue(), "/aws/bedrock-agentcore/"):
			return true
		case agentKey(k):
			return true
		}
	}
	for _, kv := range s.Span.GetAttributes() {
		if agentKey(kv.GetKey()) {
			return true
		}
	}
	name := s.Span.GetName()
	for _, p := range agentSpanNames {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
