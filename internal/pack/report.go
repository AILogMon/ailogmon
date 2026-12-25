// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pack

// SECURITY CONTEXT
// Entry Points  : activity.line (selected evidence lines), Pack.report
// Trust Boundary: every text from a file is untrusted
// Data Sinks    : report.html, which people open in a browser
// Auth Required : No
// Sensitive Data: Yes - activity of one agent, names of approvers
// Known Risks   : the report is only as good as the check result that it shows first
// Created       : 2026-12-25

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AILogMon/ailogmon/internal/detect"
	"github.com/AILogMon/ailogmon/internal/event"
	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/ocsf"
)

const (
	maxRows = 200 // of each list in the report
	maxShow = 500 // bytes of each text in the report
	maxWord = 24  // bytes of a word that is not broken in a table
)

//go:embed report.html
var reportHTML string

// [SECURE]: html/template escapes every value for its place in the page.
var reportTemplate = template.Must(template.New(reportName).Funcs(template.FuncMap{
	"show": show, "when": when, "quote": shellQuote, "long": long,
}).Parse(reportHTML))

// show makes a text from a file safe to read: no control characters, or ones
// that change the direction of the text, and not too long.
func show(s string) string {
	cut := ""
	if len(s) > maxShow {
		s, cut = strings.ToValidUTF8(s[:maxShow], ""), "... (cut)"
	}
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		s = strconv.Quote(s)
	}
	return s + cut
}

// long says whether s, as show returns it, has a word, such as an ID, that must be broken to fit in
// a table column. Other words are not broken.
func long(s string) bool {
	return slices.ContainsFunc(strings.Fields(show(s)), func(w string) bool { return len(w) > maxWord })
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// shellQuote returns s as one argument for a POSIX shell, or for bash if s
// has characters that cannot be printed. Then all bytes outside ASCII become
// \xNN, because bash knows \uNNNN only in a UTF-8 locale.
func shellQuote(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		var q strings.Builder
		escaped := false // the last byte is \xNN
		for _, c := range []byte(s) {
			switch {
			// Some shells read more than two digits after \x.
			case c < ' ' || c > '~' || escaped && strings.IndexByte("0123456789abcdefABCDEF", c) >= 0:
				fmt.Fprintf(&q, `\x%02x`, c)
				escaped = true
				continue
			case c == '\'' || c == '\\':
				q.WriteByte('\\')
			}
			q.WriteByte(c)
			escaped = false
		}
		return "$'" + q.String() + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type count struct {
	A, B string
	N    int
}

// list is a list for the report, cut to maxRows.
type list[T any] struct {
	Rows  []T
	Total int
}

func cut[T any](rows []T) list[T] { return list[T]{rows[:min(len(rows), maxRows)], len(rows)} }

type counter map[[2]string]int

func (c counter) add(a, b string) {
	if a+b != "" {
		c[[2]string{a, b}]++
	}
}

// List returns the counts, highest first.
func (c counter) List() list[count] {
	var rows []count
	for k, n := range c {
		rows = append(rows, count{k[0], k[1], n})
	}
	slices.SortFunc(rows, func(x, y count) int {
		return cmp.Or(cmp.Compare(y.N, x.N), cmp.Compare(x.A, y.A), cmp.Compare(x.B, y.B))
	})
	return cut(rows)
}

// activity sums up the selected lines.
type activity struct {
	Events, Errors                                    int
	Tools, Operations, DataClasses, Destinations, Err counter
	Severities                                        map[string]int
	findings                                          []detect.Finding
}

func newActivity() *activity {
	return &activity{Tools: counter{}, Operations: counter{}, DataClasses: counter{}, Destinations: counter{}, Err: counter{}, Severities: map[string]int{}}
}

func (a *activity) line(b []byte) {
	var l struct {
		Type    string          `json:"type"`
		Event   event.Event     `json:"event"`
		Finding *detect.Finding `json:"finding"`
	}
	// A field of a wrong type stays empty: the check reports such lines.
	_ = json.Unmarshal(b, &l)
	switch l.Type {
	case "event":
		e := l.Event
		a.Events++
		a.Operations.add(e.Operation, "")
		if e.ToolName != "" {
			a.Tools.add(e.ToolName, e.ResourceAction)
		}
		a.DataClasses.add(e.DataClass, "")
		a.Destinations.add(e.ResourceURI, "")
		if e.Outcome == "error" {
			a.Errors++
			a.Err.add(cmp.Or(e.ErrorType, "(no type)"), "")
		}
	case "finding":
		if l.Finding != nil {
			a.finding(*l.Finding)
		}
	case "":
		var f ocsf.DetectionFinding
		_ = json.Unmarshal(b, &f)
		text := func(k string) string { s, _ := f.Unmapped["ailogmon."+k].(string); return s }
		a.finding(detect.Finding{Time: time.UnixMilli(f.Time), Severity: detect.Severity(f.Severity), Rule: f.FindingInfo.Title,
			Class: text("taxonomy_class"), Summary: f.Message, SessionID: text("session_id")})
	}
}

var severities = []string{"critical", "high", "medium", "info"}

func (a *activity) finding(f detect.Finding) {
	sev := strings.ToLower(string(f.Severity))
	if sev == "informational" {
		sev = "info"
	}
	if !slices.Contains(severities, sev) {
		sev = "other"
	}
	f.Severity = detect.Severity(sev)
	a.Severities[sev]++
	a.findings = append(a.findings, f)
}

// SeverityCounts returns the number of findings by severity, worst first.
func (a *activity) SeverityCounts() list[count] {
	var rows []count
	for _, sev := range append(slices.Clone(severities), "other") {
		if n := a.Severities[sev]; n > 0 {
			rows = append(rows, count{A: sev, N: n})
		}
	}
	return cut(rows)
}

// Findings returns the worst ones first, then by time.
func (a *activity) Findings() list[detect.Finding] {
	rank := func(f detect.Finding) int {
		if i := slices.Index(severities, string(f.Severity)); i >= 0 {
			return i
		}
		return len(severities)
	}
	slices.SortStableFunc(a.findings, func(x, y detect.Finding) int {
		return cmp.Or(cmp.Compare(rank(x), rank(y)), x.Time.Compare(y.Time))
	})
	return cut(a.findings)
}

// approval is a decision with its list of items cut.
type approval struct {
	evidence.Decision
	Items list[string]
}

func (p *Pack) report(w io.Writer, act *activity) error {
	var approvals []approval
	for _, d := range p.decisions {
		if d.Action != evidence.ActionProfileInUse && p.Scope.InPeriod(d.Time) {
			approvals = append(approvals, approval{d, cut(d.Items)})
		}
	}
	problems := 0
	for n := range maps.Values(p.Source.IssueCounts) {
		problems += n
	}
	otherKeys := slices.DeleteFunc(slices.Clone(p.manifest.PublicKeyIDs), func(id string) bool { return id == p.manifest.SignedBy })
	return reportTemplate.Execute(w, map[string]any{
		"M": p.manifest, "OtherKeys": otherKeys, "Source": p.Source, "Selected": p.selection, "Activity": act,
		"Issues": cut(p.selection.Issues), "Problems": problems, "OtherProblems": problems - len(p.selection.Issues),
		"Profiles": cut(p.profileRows()), "Approvals": cut(approvals), "HasLog": p.DecisionLog != nil,
		"UncheckedKeys": p.Verifier == nil && p.manifest.SignedRecords > 0,
		"NoSessions":    p.decided && p.selection.Sessions == 0,
		"HasDecisions":  p.Source.Decisions > 0, "Findings": act.Findings(),
	})
}
