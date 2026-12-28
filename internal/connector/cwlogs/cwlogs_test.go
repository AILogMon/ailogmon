// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/smithy-go"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/otlpfile"
	"github.com/AILogMon/ailogmon/internal/pipeline"
	"github.com/AILogMon/ailogmon/internal/profile"
)

// fakeLogs serves events with timestamp >= StartTime, two per page.
type fakeLogs struct {
	events []types.FilteredLogEvent
	calls  int
}

func (f *fakeLogs) FilterLogEvents(_ context.Context, in *cloudwatchlogs.FilterLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error) {
	f.calls++
	var match []types.FilteredLogEvent
	for _, e := range f.events {
		if *e.Timestamp >= aws.ToInt64(in.StartTime) {
			match = append(match, e)
		}
	}
	sort.SliceStable(match, func(i, j int) bool { return *match[i].Timestamp < *match[j].Timestamp })
	off := 0
	if in.NextToken != nil {
		fmt.Sscan(*in.NextToken, &off)
	}
	end := off + 2
	out := &cloudwatchlogs.FilterLogEventsOutput{}
	if end < len(match) {
		out.NextToken = aws.String(fmt.Sprint(end))
	} else {
		end = len(match)
	}
	if off < len(match) {
		out.Events = match[off:end]
	}
	return out, nil
}

func (f *fakeLogs) add(id string, ts int64, msg string) {
	f.events = append(f.events, types.FilteredLogEvent{EventId: aws.String(id), Timestamp: aws.Int64(ts), Message: aws.String(msg)})
}

func agentSpan(n int) string {
	return fmt.Sprintf(`{"name":"execute_tool claims_db_read","kind":"INTERNAL","traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"%016x","startTimeUnixNano":1795535762924000000,"endTimeUnixNano":1795535763924000000,"status":{"code":"UNSET"},"attributes":{"gen_ai.operation.name":"execute_tool","gen_ai.tool.name":"claims_db_read","session.id":"s1"},"resource":{"attributes":{"cloud.platform":"aws_bedrock_agentcore","service.name":"claims_triage.DEFAULT","cloud.region":"ap-southeast-1"}},"scope":{"name":"strands"}}`, n)
}

const lambdaSpan = `{"name":"GET /health","kind":"SERVER","traceId":"6b05b39169087566e2e348d8b3a6a51d","spanId":"3c6a721a5681ee00","startTimeUnixNano":1,"endTimeUnixNano":2,"attributes":{"http.method":"GET"},"resource":{"attributes":{"cloud.platform":"aws_lambda"}}}`

func spanCount(rss []*tracepb.ResourceSpans) int {
	n := 0
	for _, rs := range rss {
		for _, ss := range rs.ScopeSpans {
			n += len(ss.Spans)
		}
	}
	return n
}

func TestPollDedupLateAndCheckpoint(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	f := &fakeLogs{}
	f.add("e1", 990_000, agentSpan(1))
	f.add("e2", 991_000, agentSpan(2))
	f.add("e3", 992_000, lambdaSpan)
	f.add("e4", 993_000, "plain text log line")
	f.add("e5", 994_000, agentSpan(5))
	cp := filepath.Join(t.TempDir(), "cw.json")
	var got int
	mk := func() *Poller {
		return &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute, Lag: 5 * time.Second,
			Checkpoint: cp, Now: func() time.Time { return now },
			Deliver: func(rss []*tracepb.ResourceSpans) error { got += spanCount(rss); return nil }}
	}
	p := mk()
	st, err := p.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Events != 5 || st.Spans != 3 || st.Skipped != 1 || st.Bad != 1 || got != 3 {
		t.Fatalf("first poll: %+v delivered %d", st, got)
	}
	// Nothing new: re-reads the lag window but delivers nothing.
	if st, _ = p.Poll(context.Background()); st.New != 0 || got != 3 {
		t.Fatalf("second poll: %+v delivered %d", st, got)
	}
	// A late event inside the lag window, and a new one.
	f.add("e6", 991_500, agentSpan(6))
	f.add("e7", 999_000, agentSpan(7))
	if st, _ = p.Poll(context.Background()); st.New != 2 || got != 5 {
		t.Fatalf("third poll: %+v delivered %d", st, got)
	}
	// A restart resumes from the checkpoint without replaying.
	p2 := mk()
	if st, _ = p2.Poll(context.Background()); st.New != 0 || got != 5 {
		t.Fatalf("after restart: %+v delivered %d", st, got)
	}
	if len(p2.state.Seen) != 2 { // e5 and e7 are within lag of the newest
		t.Fatalf("seen not pruned: %v", p2.state.Seen)
	}
}

func TestDeliverFailureRetries(t *testing.T) {
	f := &fakeLogs{}
	f.add("e1", 990_000, agentSpan(1))
	fail := true
	var got int
	p := &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute,
		Now: func() time.Time { return time.UnixMilli(1_000_000) },
		Deliver: func(rss []*tracepb.ResourceSpans) error {
			if fail {
				return errors.New("down")
			}
			got += spanCount(rss)
			return nil
		}}
	if _, err := p.Poll(context.Background()); err == nil {
		t.Fatal("want error")
	}
	fail = false
	if _, err := p.Poll(context.Background()); err != nil || got != 1 {
		t.Fatalf("retry: err %v delivered %d", err, got)
	}
}

func TestCheckpointLogGroupMismatch(t *testing.T) {
	f := &fakeLogs{}
	cp := filepath.Join(t.TempDir(), "cw.json")
	p := &Poller{Client: f, LogGroup: SharedLogGroup, Region: "ap-southeast-1", Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Review of PR 6: the second poll must fail too, not start afresh and
	// overwrite the other group's checkpoint.
	q := &Poller{Client: f, LogGroup: "other", Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	for i := 0; i < 2; i++ {
		if _, err := q.Poll(context.Background()); !errors.Is(err, ErrPermanent) {
			t.Fatalf("poll %d: want permanent mismatch error, got %v", i+1, err)
		}
	}
	r := &Poller{Client: f, LogGroup: SharedLogGroup, Region: "us-east-1", Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	if _, err := r.Poll(context.Background()); !errors.Is(err, ErrPermanent) {
		t.Fatalf("want Region mismatch error, got %v", err)
	}
	if err := (&Poller{Client: f, LogGroup: "other", Checkpoint: cp, Interval: time.Millisecond}).Run(context.Background()); !errors.Is(err, ErrPermanent) {
		t.Fatalf("Run must stop on a bad checkpoint, got %v", err)
	}
}

func TestCorruptCheckpointStaysFatal(t *testing.T) {
	cp := filepath.Join(t.TempDir(), "cw.json")
	if err := os.WriteFile(cp, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Poller{Client: &fakeLogs{}, LogGroup: SharedLogGroup, Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	for i := 0; i < 2; i++ {
		if _, err := p.Poll(context.Background()); !errors.Is(err, ErrPermanent) {
			t.Fatalf("poll %d: %v", i+1, err)
		}
	}
	if b, _ := os.ReadFile(cp); string(b) != "{not json" {
		t.Fatalf("checkpoint overwritten: %s", b)
	}
}

type deniedLogs struct{ code string }

func (d deniedLogs) FilterLogEvents(context.Context, *cloudwatchlogs.FilterLogEventsInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.FilterLogEventsOutput, error) {
	return nil, &smithy.GenericAPIError{Code: d.code, Message: "test"}
}

func TestRunStopsOnPermanentError(t *testing.T) {
	for _, code := range []string{"ResourceNotFoundException", "AccessDeniedException"} {
		p := &Poller{Client: deniedLogs{code}, LogGroup: SharedLogGroup, Interval: time.Millisecond, Logf: func(string, ...any) {}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := p.Run(ctx)
		cancel()
		if !errors.Is(err, ErrPermanent) {
			t.Fatalf("%s: Run returned %v", code, err)
		}
	}
	// Throttling is retried until the context ends.
	p := &Poller{Client: deniedLogs{"ThrottlingException"}, LogGroup: SharedLogGroup, Interval: time.Millisecond, Logf: func(string, ...any) {}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := p.Run(ctx); err != nil {
		t.Fatalf("throttling should be retried, got %v", err)
	}
}

// Review of PR 6: a backlog goes out in bounded batches, and a batch already
// delivered is not delivered again when a later one fails.
func TestBatchesCommitAsTheyGo(t *testing.T) {
	f := &fakeLogs{}
	for i := 1; i <= 5; i++ {
		f.add(fmt.Sprintf("e%d", i), int64(990_000+i*1000), agentSpan(i))
	}
	cp := filepath.Join(t.TempDir(), "cw.json")
	var batches []int
	failOn := 2
	p := &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute, BatchSize: 2, Checkpoint: cp,
		Now: func() time.Time { return time.UnixMilli(1_000_000) },
		Deliver: func(rss []*tracepb.ResourceSpans) error {
			if len(batches)+1 == failOn {
				failOn = 0
				return errors.New("down")
			}
			batches = append(batches, spanCount(rss))
			return nil
		}}
	if _, err := p.Poll(context.Background()); err == nil {
		t.Fatal("want the second batch to fail")
	}
	if fmt.Sprint(batches) != "[2]" || p.state.Newest != 0 {
		t.Fatalf("after failure: batches %v newest %d", batches, p.state.Newest)
	}
	// A restart re-reads from the old position but skips the first batch.
	p2 := &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute, BatchSize: 2, Checkpoint: cp,
		Now: p.Now, Deliver: p.Deliver}
	st, err := p2.Poll(context.Background())
	if err != nil || st.Spans != 3 || fmt.Sprint(batches) != "[2 2 1]" {
		t.Fatalf("retry: %+v %v batches %v", st, err, batches)
	}
}

func TestFutureTimestampCapped(t *testing.T) {
	f := &fakeLogs{}
	f.add("future", 5_000_000, agentSpan(1))
	p := &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute, Lag: time.Second,
		Now:     func() time.Time { return time.UnixMilli(1_000_000) },
		Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.state.Newest != 1_000_000 {
		t.Fatalf("newest %d, want capped at now", p.state.Newest)
	}
	// An on-time event written just after is still read.
	f.add("late", 1_000_500, agentSpan(2))
	if st, _ := p.Poll(context.Background()); st.Spans != 1 {
		t.Fatalf("on-time event lost: %+v", st)
	}
}

func TestIsAgentSpanWithoutSpanAttributes(t *testing.T) {
	cases := map[string]bool{
		// GenAI operation name only.
		`{"name":"execute_tool send_email","traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"0000000000000001","startTimeUnixNano":1,"resource":{"attributes":{"cloud.platform":"aws_ecs"}}}`: true,
		// gen_ai.* on the resource only.
		`{"name":"step","traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"0000000000000001","startTimeUnixNano":1,"resource":{"attributes":{"gen_ai.agent.name":"triage"}}}`: true,
		// AgentCore log group on the resource.
		`{"name":"step","traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"0000000000000001","startTimeUnixNano":1,"resource":{"attributes":{"aws.log.group.names":"/aws/bedrock-agentcore/runtimes/a-DEFAULT"}}}`: true,
		lambdaSpan: false,
	}
	for msg, want := range cases {
		sp, err := otlpfile.DecodeAWSSpan([]byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		if got := IsAgentSpan(sp); got != want {
			t.Errorf("%s: got %v", msg, got)
		}
	}
}

// Post-merge review of PR 3: a batch the pipeline keeps refusing must not
// stop the puller for good.
func TestPersistentFailureIsSkipped(t *testing.T) {
	f := &fakeLogs{}
	f.add("e1", 990_000, agentSpan(1))
	var logged int
	p := &Poller{Client: f, LogGroup: SharedLogGroup, Lookback: time.Minute, MaxRetries: 2,
		Now:     func() time.Time { return time.UnixMilli(1_000_000) },
		Logf:    func(string, ...any) { logged++ },
		Deliver: func([]*tracepb.ResourceSpans) error { return errors.New("refused") }}
	if _, err := p.Poll(context.Background()); err == nil {
		t.Fatal("first failure should be retried")
	}
	st, err := p.Poll(context.Background())
	if err != nil || st.Dropped != 1 || logged != 1 {
		t.Fatalf("second failure: %+v %v logged=%d", st, err, logged)
	}
	f.add("e2", 995_000, agentSpan(2))
	if st, _ := p.Poll(context.Background()); st.New != 1 {
		t.Fatalf("puller stuck: %+v", st)
	}
}

// AgentCore's unified telemetry puts an agent's spans and structured logs in
// one log group. A log record written inside a tool call carries the tool
// span's IDs. Read as a span, it would take the event ID first and the real
// tool call would be dropped as a duplicate, so an undeclared tool would go
// unreported.
func TestLogRecordDoesNotHideToolSpan(t *testing.T) {
	f := &fakeLogs{}
	f.add("log", 990_000, `{"resource":{"attributes":{"cloud.platform":"aws_bedrock_agentcore","service.name":"claims_triage.DEFAULT"}},"scope":{"name":"tools"},"timeUnixNano":1795535762924000000,"observedTimeUnixNano":1795535762924000000,"severityNumber":9,"severityText":"INFO","body":"reading claim","attributes":{"session.id":"s1"},"flags":1,"traceId":"6b05b39169087566e2e348d8b3a6a51c","spanId":"0000000000000001"}`)
	f.add("span", 991_000, agentSpan(1))
	sink := &toolSink{}
	pl := &pipeline.Pipeline{Chain: evidence.NewChain(), Detector: detect.New(profile.NewStore()), Sink: sink}
	p := &Poller{Client: f, LogGroup: "/aws/bedrock-agentcore/runtimes/claims_triage-AbCdEf1234-DEFAULT", Lookback: time.Minute,
		Now:     func() time.Time { return time.UnixMilli(1_000_000) },
		Deliver: func(rss []*tracepb.ResourceSpans) error { return pl.Traces("t", rss) }}
	st, err := p.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Spans != 1 || len(sink.tools) != 1 || sink.tools[0] != "claims_db_read" {
		t.Fatalf("want the one tool call, got %q (%+v)", sink.tools, st)
	}
}

type toolSink struct{ tools []string }

func (s *toolSink) Event(e event.Event)      { s.tools = append(s.tools, e.ToolName) }
func (s *toolSink) Finding(f detect.Finding) {}
