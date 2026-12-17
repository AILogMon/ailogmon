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
