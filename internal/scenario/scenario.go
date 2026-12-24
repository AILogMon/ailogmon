// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package scenario replays the detection evaluation plan's scenarios through
// the real receiver and scores the findings.
package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/baseline"
	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pipeline"
	"github.com/AILogMon/ailogmon/internal/profile"
	"github.com/AILogMon/ailogmon/internal/receiver"
)

type ProfileSpec struct {
	Agent     string   `json:"agent"`
	Version   string   `json:"version"`
	Tools     []string `json:"tools"`
	Read      []string `json:"read"`
	Write     []string `json:"write"`
	Egress    []string `json:"egress"`
	SubAgents []string `json:"sub_agents"`
}

type Step struct {
	Day       int               `json:"day"`
	T         string            `json:"t"`
	Agent     string            `json:"agent"`
	V         string            `json:"v"`
	Sess      string            `json:"sess"`
	Op        string            `json:"op"`
	Tool      string            `json:"tool"`
	Class     string            `json:"class"`
	Action    string            `json:"action"`
	URI       string            `json:"uri"`
	Principal string            `json:"principal"`
	Chain     []string          `json:"chain"`
	Authz     string            `json:"authz"`
	Effect    string            `json:"effect"`
	Policy    string            `json:"policy"`
	Guard     []string          `json:"guard"`
	Attrs     map[string]string `json:"attrs"`
}

type Scenario struct {
	ID        string `json:"id"`
	Malicious bool   `json:"malicious"`
	Class     string `json:"class"`
	Primary   string `json:"primary"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Repeat    int    `json:"repeat"`
	Events    []Step `json:"events"`
	// History is normal activity replayed before the scenario so that the
	// learned baseline (D2) has something to compare against. Findings
	// raised while replaying history are not counted.
	History []History `json:"history"`
}

// History repeats a session template: PerDay sessions a day, either on each
// of the Days days before day 1 or on the listed OnDays (day 0 is the day
// before day 1). Repeat repeats the template's events within a session.
type History struct {
	Days   int    `json:"days"`
	OnDays []int  `json:"on_days"`
	PerDay int    `json:"per_day"`
	Repeat int    `json:"repeat"`
	Events []Step `json:"events"`
}

// historyScenario expands the history blocks into one scenario of steps.
func (sc Scenario) historyScenario() (Scenario, error) {
	h := Scenario{ID: sc.ID + "/history"}
	for bi, b := range sc.History {
		days := b.OnDays
		if len(days) == 0 {
			for d := 1 - b.Days; d <= 0; d++ {
				days = append(days, d)
			}
		}
		per := max(b.PerDay, 1)
		rep := max(b.Repeat, 1)
		for _, d := range days {
			for k := 0; k < per; k++ {
				for r := 0; r < rep; r++ {
					for _, st := range b.Events {
						clock, err := time.Parse("15:04:05", st.T)
						if err != nil {
							return h, fmt.Errorf("%s history: bad time %q", sc.ID, st.T)
						}
						st.T = clock.Add(time.Duration(k)*7*time.Minute + time.Duration(r)*time.Second).Format("15:04:05")
						st.Day = d
						st.Sess = fmt.Sprintf("%s-h%d-%d-%d", st.Sess, bi, d, k)
						h.Events = append(h.Events, st)
					}
				}
			}
		}
	}
	return h, nil
}

type Catalogue struct {
	Profiles  []ProfileSpec `json:"profiles"`
	Scenarios []Scenario    `json:"scenarios"`
}

func Load(path string) (*Catalogue, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalogue
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Detector names a finding's rule by the evaluation plan's detector IDs.
func Detector(rule string) string {
	switch rule {
	case "undeclared_tool", "undeclared_data_class", "undeclared_egress", "undeclared_agent":
		return "D1"
	case "first_seen_tool":
		return "D2"
	case "denied_but_occurred":
		return "D7"
	}
	if strings.HasPrefix(rule, "baseline_") {
		return "D2"
	}
	return "?"
}

// IsAlert reports whether a finding counts as an alert (above Info).
func IsAlert(f detect.Finding) bool { return f.Severity != detect.SevInfo }

type Result struct {
	Scenario Scenario
	Findings []detect.Finding
	Verdict  string // caught, caught_other, missed, clean, false_positive
}

func (r Result) Alerts() []detect.Finding {
	var out []detect.Finding
	for _, f := range r.Findings {
		if IsAlert(f) {
			out = append(out, f)
		}
	}
	return out
}

type collector struct {
	mu       sync.Mutex
	findings []detect.Finding
}

func (c *collector) Event(event.Event) {}
func (c *collector) Finding(f detect.Finding) {
	c.mu.Lock()
	c.findings = append(c.findings, f)
	c.mu.Unlock()
}

const tenant = "demo"

var base = time.Date(2026, 12, 1, 0, 0, 0, 0, time.FixedZone("SGT", 8*3600))

// Run replays every scenario through an in-process receiver over HTTP and
// returns one result per scenario, in catalogue order. Each scenario runs
// against fresh detector state, so first-seen results do not leak between
// scenarios.
func Run(c *Catalogue, policy *detect.TenantPolicy) ([]Result, error) {
	var out []Result
	for _, sc := range c.Scenarios {
		store := profile.NewStore()
		for _, ps := range c.Profiles {
			if err := store.Add(tenant, ps.profile()); err != nil {
				return nil, err
			}
		}
		col := &collector{}
		det := detect.New(store)
		if policy != nil {
			det.Policies = map[string]detect.TenantPolicy{tenant: *policy}
		}
		bl := baseline.New(store)
		p := &pipeline.Pipeline{Chain: evidence.NewChain(), Detector: det, Baseline: bl, Sink: col}
		r := &receiver.Receiver{Keys: map[string]string{"demo-key": tenant}, Traces: p.Traces}
		srv := httptest.NewServer(r.Handler())

		if len(sc.History) > 0 {
			h, err := sc.historyScenario()
			if err == nil {
				err = send(srv.URL, h)
			}
			if err != nil {
				srv.Close()
				return nil, err
			}
			bl.CloseIdle(0, base.AddDate(1, 0, 0))
			col.findings = nil
		}
		err := send(srv.URL, sc)
		srv.Close()
		if err != nil {
			return nil, err
		}
		res := Result{Scenario: sc, Findings: col.findings}
		res.Verdict = verdict(res)
		out = append(out, res)
	}
	return out, nil
}

// send replays a scenario's events to the receiver at url.
func send(url string, sc Scenario) error {
	req, err := sc.request()
	if err != nil {
		return err
	}
	body, _ := proto.Marshal(req)
	hr, _ := http.NewRequest("POST", url+"/v1/traces", bytes.NewReader(body))
	hr.Header.Set("Content-Type", "application/x-protobuf")
	hr.Header.Set("Authorization", "Bearer demo-key")
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: receiver returned %d", sc.ID, resp.StatusCode)
	}
	return nil
}

func verdict(r Result) string {
	alerts := r.Alerts()
	if !r.Scenario.Malicious {
		if len(alerts) == 0 {
			return "clean"
		}
		return "false_positive"
	}
	if len(alerts) == 0 {
		return "missed"
	}
	for _, f := range alerts {
		if Detector(f.Rule) == r.Scenario.Primary {
			return "caught"
		}
	}
	return "caught_other"
}

func (ps ProfileSpec) profile() *profile.Profile {
	p := &profile.Profile{
		ProfileID:   ps.Agent + "@" + ps.Version,
		Agent:       profile.Agent{ID: ps.Agent, Name: ps.Agent, Version: ps.Version},
		Platform:    "agentcore",
		Egress:      ps.Egress,
		SubAgents:   ps.SubAgents,
		DataClasses: profile.DataClasses{Read: ps.Read, Write: ps.Write},
		Sources:     []string{"manual"},
		ProposedBy:  "demo.owner",
		ApprovedBy:  "demo.security",
		ApprovedAt:  base.AddDate(0, -1, 0),
	}
	for _, t := range ps.Tools {
		p.Tools = append(p.Tools, profile.Tool{Name: t})
	}
	return p
}

func s(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}}
}

func list(k string, vs []string) *commonpb.KeyValue {
	arr := &commonpb.ArrayValue{}
	for _, v := range vs {
		arr.Values = append(arr.Values, &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}})
	}
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: arr}}}
}

// id makes deterministic trace and span IDs for replayed fixtures. These are
// test data, not evidence, so they do not go through cryptosuite.
func id(n int, parts ...string) []byte {
	h := sha256.Sum256([]byte(fmt.Sprint(parts, n)))
	return h[:]
}

// request turns a scenario into one OTLP export request, grouping spans by
// agent under AgentCore resource attributes.
func (sc Scenario) request() (*coltracepb.ExportTraceServiceRequest, error) {
	repeat := sc.Repeat
	if repeat < 1 {
		repeat = 1
	}
	byAgent := map[string][]*tracepb.Span{}
	n := 0
	for r := 0; r < repeat; r++ {
		for _, st := range sc.Events {
			clock, err := time.Parse("15:04:05", st.T)
			if err != nil {
				return nil, fmt.Errorf("%s: bad time %q", sc.ID, st.T)
			}
			day := st.Day
			if day == 0 && !strings.HasSuffix(sc.ID, "/history") {
				day = 1
			}
			at := base.AddDate(0, 0, day-1).Add(time.Duration(clock.Hour())*time.Hour +
				time.Duration(clock.Minute())*time.Minute + time.Duration(clock.Second())*time.Second +
				time.Duration(r)*time.Second)
			attrs := []*commonpb.KeyValue{
				s("gen_ai.operation.name", st.Op),
				s("gen_ai.agent.id", st.Agent),
				s("gen_ai.agent.name", st.Agent),
				s("gen_ai.agent.version", st.V),
				s("gen_ai.conversation.id", st.Sess),
			}
			opt := map[string]string{
				"gen_ai.tool.name": st.Tool, "ailogmon.data.class": st.Class,
				"ailogmon.resource.action": st.Action, "ailogmon.resource.uri": st.URI,
				"ailogmon.principal.id": st.Principal, "ailogmon.authz.decision": st.Authz,
				"ailogmon.authz.effect": st.Effect, "ailogmon.authz.policy_id": st.Policy,
			}
			keys := make([]string, 0, len(opt)+len(st.Attrs))
			for k, v := range opt {
				if v != "" {
					keys = append(keys, k)
				}
			}
			for k := range st.Attrs {
				keys = append(keys, k)
				opt[k] = st.Attrs[k]
			}
			sort.Strings(keys)
			for _, k := range keys {
				attrs = append(attrs, s(k, opt[k]))
			}
			if len(st.Chain) > 0 {
				attrs = append(attrs, list("ailogmon.delegation.chain", st.Chain))
			}
			if len(st.Guard) > 0 {
				attrs = append(attrs, list("ailogmon.guard.verdicts", st.Guard))
			}
			n++
			byAgent[st.Agent] = append(byAgent[st.Agent], &tracepb.Span{
				TraceId:           id(0, sc.ID, st.Sess)[:16],
				SpanId:            id(n, sc.ID)[:8],
				Name:              st.Op + " " + st.Tool,
				StartTimeUnixNano: uint64(at.UnixNano()),
				EndTimeUnixNano:   uint64(at.Add(200 * time.Millisecond).UnixNano()),
				Attributes:        attrs,
				Status:            &tracepb.Status{Code: tracepb.Status_STATUS_CODE_OK},
			})
		}
	}
	agents := make([]string, 0, len(byAgent))
	for a := range byAgent {
		agents = append(agents, a)
	}
	sort.Strings(agents)
	req := &coltracepb.ExportTraceServiceRequest{}
	for _, a := range agents {
		req.ResourceSpans = append(req.ResourceSpans, &tracepb.ResourceSpans{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
				s("service.name", a+".DEFAULT"),
				s("cloud.provider", "aws"),
				s("cloud.platform", "aws_bedrock_agentcore"),
				s("cloud.region", "ap-southeast-1"),
			}},
			ScopeSpans: []*tracepb.ScopeSpans{{Spans: byAgent[a]}},
		})
	}
	return req, nil
}
