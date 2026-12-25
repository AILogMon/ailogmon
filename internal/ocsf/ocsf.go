// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Package ocsf turns AILogMon findings into OCSF Detection Finding records
// (class 2004, category 2 Findings), the format SIEMs and security lakes
// ingest natively (ADR-007).
package ocsf

import (
	"time"

	"github.com/AILogMon/ailogmon/internal/detect"
)

const (
	SchemaVersion = "1.3.0"
	categoryUID   = 2    // Findings
	classUID      = 2004 // Detection Finding
	activityNew   = 1    // Create
	statusNew     = 1    // New
)

// Version is the AILogMon version stamped into metadata.product.
var Version = "dev"

var severityID = map[detect.Severity]int{
	detect.SevInfo: 1, detect.SevMedium: 3, detect.SevHigh: 4, detect.SevCritical: 5,
}

var severityName = map[detect.Severity]string{
	detect.SevInfo: "Informational", detect.SevMedium: "Medium", detect.SevHigh: "High", detect.SevCritical: "Critical",
}

type Product struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

type Metadata struct {
	Version   string  `json:"version"`
	Product   Product `json:"product"`
	TenantUID string  `json:"tenant_uid,omitempty"`
}

type Analytic struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	TypeID int    `json:"type_id"`
	UID    string `json:"uid"`
}

type FindingInfo struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	Desc        string   `json:"desc"`
	Types       []string `json:"types,omitempty"`
	CreatedTime int64    `json:"created_time"`
	Analytic    Analytic `json:"analytic"`
}

type Resource struct {
	UID  string `json:"uid"`
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
}

// DetectionFinding is the subset of the OCSF class that AILogMon fills.
// AILogMon-specific detail (taxonomy class, evidence hash, profile) goes in
// unmapped, as OCSF intends for vendor fields.
type DetectionFinding struct {
	ActivityID   int            `json:"activity_id"`
	ActivityName string         `json:"activity_name"`
	CategoryUID  int            `json:"category_uid"`
	ClassUID     int            `json:"class_uid"`
	TypeUID      int            `json:"type_uid"`
	SeverityID   int            `json:"severity_id"`
	Severity     string         `json:"severity"`
	StatusID     int            `json:"status_id"`
	Time         int64          `json:"time"`
	Message      string         `json:"message"`
	IsAlert      bool           `json:"is_alert"`
	Metadata     Metadata       `json:"metadata"`
	FindingInfo  FindingInfo    `json:"finding_info"`
	Resources    []Resource     `json:"resources"`
	Unmapped     map[string]any `json:"unmapped"`
}

// FromFinding converts one finding.
func FromFinding(f detect.Finding) DetectionFinding {
	ms := f.Time.UnixMilli()
	types := []string{}
	if f.Class != "" {
		types = append(types, "ailogmon:"+f.Class)
	}
	return DetectionFinding{
		ActivityID: activityNew, ActivityName: "Create",
		CategoryUID: categoryUID, ClassUID: classUID, TypeUID: classUID*100 + activityNew,
		SeverityID: severityID[f.Severity], Severity: severityName[f.Severity],
		StatusID: statusNew, Time: ms, Message: f.Summary,
		IsAlert: f.Severity != detect.SevInfo,
		Metadata: Metadata{Version: SchemaVersion, TenantUID: f.TenantID,
			Product: Product{Name: "AILogMon", VendorName: "AILogMon", Version: Version}},
		FindingInfo: FindingInfo{UID: f.ID, Title: f.Rule, Desc: f.Summary, Types: types, CreatedTime: ms,
			Analytic: Analytic{Name: f.Rule, Type: "Rule", TypeID: 1, UID: f.Rule}},
		Resources: []Resource{{UID: f.AgentID, Name: f.AgentVersion, Type: "AI Agent"}},
		Unmapped: map[string]any{
			"ailogmon.kind":             f.Kind,
			"ailogmon.taxonomy_class":   f.Class,
			"ailogmon.platform":         f.Platform,
			"ailogmon.profile_id":       f.ProfileID,
			"ailogmon.version_resolved": f.VersionResolved,
			"ailogmon.session_id":       f.SessionID,
			"ailogmon.event_id":         f.EventID,
			"ailogmon.event_hash":       f.EventHash,
		},
	}
}

// ToFinding reverses FromFinding. The time is cut to milliseconds. Severity is
// empty if the record's severity_id is not one that AILogMon writes.
func ToFinding(d DetectionFinding) detect.Finding {
	text := func(key string) string { s, _ := d.Unmapped["ailogmon."+key].(string); return s }
	f := detect.Finding{
		ID: d.FindingInfo.UID, Time: time.UnixMilli(d.Time).UTC(), Rule: d.FindingInfo.Analytic.UID,
		Kind: text("kind"), Class: text("taxonomy_class"), Summary: d.Message,
		TenantID: d.Metadata.TenantUID, Platform: text("platform"), ProfileID: text("profile_id"),
		SessionID: text("session_id"), EventID: text("event_id"), EventHash: text("event_hash"),
	}
	f.VersionResolved, _ = d.Unmapped["ailogmon.version_resolved"].(bool)
	for sev, id := range severityID {
		if id == d.SeverityID {
			f.Severity = sev
		}
	}
	if len(d.Resources) > 0 {
		f.AgentID, f.AgentVersion = d.Resources[0].UID, d.Resources[0].Name
	}
	return f
}
