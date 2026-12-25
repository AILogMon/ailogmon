// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package ocsf

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
)

func TestFromFinding(t *testing.T) {
	f := detect.Finding{ID: "abc", Time: time.UnixMilli(1765000000123), Rule: "undeclared_egress", Kind: "violation",
		Class: "M5", Severity: detect.SevCritical, Summary: "send outside", AgentID: "agent-1", EventHash: "sha256:x"}
	o := FromFinding(f)
	if o.ClassUID != 2004 || o.CategoryUID != 2 || o.TypeUID != 200401 || o.SeverityID != 5 || o.Time != 1765000000123 {
		t.Fatalf("bad OCSF ids: %+v", o)
	}
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"class_uid", "category_uid", "type_uid", "severity_id", "time", "metadata", "finding_info", "activity_id"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing required OCSF attribute %s", k)
		}
	}
}

func TestToFinding(t *testing.T) {
	f := detect.Finding{ID: "abc", Time: time.UnixMilli(1765000000123).UTC(), Rule: "r", Kind: "violation", Class: "M5", Severity: detect.SevHigh,
		Summary: "s", TenantID: "t", Platform: "sdk", AgentID: "a", AgentVersion: "1", ProfileID: "p", VersionResolved: true, SessionID: "c", EventID: "e", EventHash: "h"}
	b, err := json.Marshal(FromFinding(f))
	if err != nil {
		t.Fatal(err)
	}
	var d DetectionFinding
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if got := ToFinding(d); got != f {
		t.Errorf("got %+v\nwant %+v", got, f)
	}
	if got := ToFinding(DetectionFinding{SeverityID: 6}); got.Severity != "" {
		t.Errorf("an unknown severity became %q", got.Severity)
	}
}
