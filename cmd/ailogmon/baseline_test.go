// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func stdout(t *testing.T, f func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	ferr := f()
	os.Stdout = old
	w.Close()
	b, _ := io.ReadAll(r)
	if ferr != nil {
		t.Fatal(ferr)
	}
	return string(b)
}

// An older file holds raw values. What list prints must work with approve.
func TestBaselineListApproveRedacted(t *testing.T) {
	mail := "wei.lim@" + "example.com"
	path := filepath.Join(t.TempDir(), "baseline.json")
	v1 := `{"version":1,"agents":[{"tenant_id":"acme","agent_id":"A","active_from":"2026-12-01T00:00:00Z",` +
		`"features":{"tool\u001fcrm.note":3},"pending":{` +
		`"argument\u001fcrm.note note=` + mail + `":"2026-12-02T00:00:00Z",` +
		`"argument\u001fcrm.note note=si` + mail + `":"2026-12-02T00:00:00Z"}}]}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		return stdout(t, func() error { return baselineCmd([]string{"list", "-baseline-file", path}) })
	}
	out := list()
	keys := regexp.MustCompile(`argument=crm\.note note=\[EMAIL\]#h[0-9a-f]{12}`).FindAllString(out, -1)
	if len(keys) != 2 || keys[0] == keys[1] || strings.Contains(out, "wei.lim") {
		t.Fatalf("list:\n%s", out)
	}
	got := stdout(t, func() error {
		return baselineCmd([]string{"approve", "-baseline-file", path, "-tenant", "acme", "-agent", "A", "-by", "Wei Lim", "-reason", "test", keys[0]})
	})
	if got != "approved 1 behaviours\n" {
		t.Fatal(got)
	}
	if out := list(); strings.Contains(out, keys[0]) || !strings.Contains(out, keys[1]) {
		t.Fatalf("list after approve:\n%s", out)
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "wei.lim") {
		t.Fatalf("saved file holds the raw value (%v)", err)
	}
}

func TestBaselineListApproveDestinations(t *testing.T) {
	mail := "wei.lim@" + "example.com"
	path := filepath.Join(t.TempDir(), "baseline.json")
	v2 := `{"version":2,"agents":[{"tenant_id":"acme","agent_id":"A","active_from":"2026-12-01T00:00:00Z",` +
		`"features":{"tool\u001fhttp.post":3},"pending":{` +
		`"destination\u001fhttps://a.sg/` + mail + `":"2026-12-02T00:00:00Z",` +
		`"destination\u001fhttps://a.sg/x?token=si` + mail + `":"2026-12-02T00:00:00Z"}}]}`
	if err := os.WriteFile(path, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		return stdout(t, func() error { return baselineCmd([]string{"list", "-baseline-file", path}) })
	}
	out := list()
	keys := regexp.MustCompile(`destination=\S+#h[0-9a-f]{12}`).FindAllString(out, -1)
	if len(keys) != 2 || strings.Contains(out, "wei.lim") || !strings.HasPrefix(keys[1], "destination=https://a.sg/x?token=[SECRET]#h") {
		t.Fatalf("list:\n%s", out)
	}
	// The second key has a second "=" in it.
	got := stdout(t, func() error {
		return baselineCmd([]string{"approve", "-baseline-file", path, "-tenant", "acme", "-agent", "A", "-by", "Wei Lim", "-reason", "test", keys[1]})
	})
	if got != "approved 1 behaviours\n" {
		t.Fatal(got)
	}
	if out := list(); strings.Contains(out, keys[1]) || !strings.Contains(out, keys[0]) {
		t.Fatalf("list after approve:\n%s", out)
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "wei.lim") {
		t.Fatalf("saved file holds the raw value (%v)", err)
	}
}
