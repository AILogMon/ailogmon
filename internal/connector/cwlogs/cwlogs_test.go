// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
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
		return &Poller{Client: f, LogGroup: DefaultLogGroup, Lookback: time.Minute, Lag: 5 * time.Second,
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
	p := &Poller{Client: f, LogGroup: DefaultLogGroup, Lookback: time.Minute,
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
	p := &Poller{Client: f, LogGroup: "aws/spans", Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	if _, err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	q := &Poller{Client: f, LogGroup: "other", Checkpoint: cp, Deliver: func([]*tracepb.ResourceSpans) error { return nil }}
	if _, err := q.Poll(context.Background()); err == nil {
		t.Fatal("want mismatch error")
	}
}

// Post-merge review of PR 3: a batch the pipeline keeps refusing must not
// stop the puller for good.
func TestPersistentFailureIsSkipped(t *testing.T) {
	f := &fakeLogs{}
	f.add("e1", 990_000, agentSpan(1))
	var logged int
	p := &Poller{Client: f, LogGroup: DefaultLogGroup, Lookback: time.Minute, MaxRetries: 2,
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
