// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/evidence"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

// importEvidence runs the real import command and returns the file it wrote.
func importEvidence(t *testing.T, flags ...string) string {
	t.Helper()
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.pb"), filepath.Join(dir, "out.jsonl")
	b, err := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(
		td.ToolSpan(1, "claims_db_read"), td.ToolSpan(2, "shell.exec<&>"), td.ToolSpan(3, "claims_db_read"))})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, b, 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-profiles", "../../examples/profiles", "-out", out}, flags...)
	for range 2 { // two runs append to one file
		if err := importFiles(append(args, in)); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func runVerify(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := verifyCmd(args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestVerifyImportedFile(t *testing.T) {
	for _, flags := range [][]string{{"-events"}, {"-events", "-format", "native", "-digest", "sha3-512"}} {
		path := importEvidence(t, flags...)
		code, out, errs := runVerify(path)
		if code != 0 || !strings.HasPrefix(out, "VERIFIED\n") || errs != "" {
			t.Fatalf("%v: exit %d\n%s%s", flags, code, out, errs)
		}
		for _, want := range []string{"6 events, 2 anchors", ": 2 starts,", "(0 without their event)", "anchors 1 to 1, head", "newest anchors of each log", "all records of a log were removed", "this can be a whole run", "No signatures were checked", "can append", "already anchored", "recompute every hash", "Findings are not chained"} {
			if !strings.Contains(out, want) {
				t.Errorf("output does not say %q:\n%s", want, out)
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Replace(b, []byte("claims_db_read"), []byte("claims_db_reed"), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, _ := runVerify(path); code != 1 || !strings.Contains(out, "TAMPERED "+path+":1: content does not match its hash (tenant \"default\"") {
			t.Fatalf("changed: exit %d\n%s", code, out)
		}
	}
	if code, out, _ := runVerify(importEvidence(t)); code != 3 || !strings.HasPrefix(out, "INCOMPLETE\n") {
		t.Fatalf("without -events: exit %d\n%s", code, out)
	}
}

func TestVerifyJSON(t *testing.T) {
	code, out, _ := runVerify("-json", importEvidence(t, "-events"))
	var rep evidence.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != 0 || rep.Result != evidence.Verified || rep.Events != 6 || len(rep.Agents) != 1 || rep.Agents[0].Starts != 2 || len(rep.Limits) == 0 {
		t.Fatalf("exit %d: %+v", code, rep)
	}
}

// A skipped line breaks the links around it, so the output says how to read it.
func TestVerifyLongLineHint(t *testing.T) {
	path := importEvidence(t, "-events")
	if _, out, _ := runVerify(path); strings.Contains(out, "-max-line") {
		t.Fatalf("hint without a long line:\n%s", out)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Spaces around a record do not change it, only the length of its line.
	if err := os.WriteFile(path, append(bytes.Repeat([]byte(" "), 1<<20), b...), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runVerify("-max-line", "1", path)
	if code != 1 || !strings.Contains(out, "1 lines were too long to read") || !strings.Contains(out, "larger -max-line") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, out, _ := runVerify("-max-line", "2", path); code != 0 {
		t.Fatalf("larger limit: exit %d\n%s", code, out)
	}
}

func TestVerifyErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{}x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{}, {"-nope"}, {"-max-line", "0", bad}, {filepath.Join(dir, "none")}, {dir}, {bad}} {
		if code, out, errs := runVerify(args...); code != 2 || out+errs == "" {
			t.Errorf("%q: exit %d\n%s%s", args, code, out, errs)
		}
	}
	if _, out, _ := runVerify(bad); !strings.Contains(out, bad+":1: line is not valid JSON") {
		t.Errorf("no file and line:\n%s", out)
	}
	if code, _, _ := runVerify("-h"); code != 0 {
		t.Errorf("help: exit %d", code)
	}
	if code := verifyCmd([]string{bad}, failWriter{}, &bytes.Buffer{}); code != 2 {
		t.Errorf("failed write: exit %d", code)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// Nothing from a file, or a file name, may reach a terminal unescaped.
func TestVerifyEscapesContent(t *testing.T) {
	nasty := "x\x1b[2J\u009b1m\u202e\x7f\U0001F600"
	id, err := json.Marshal(nasty)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a\x1b[31m.jsonl")
	line := `{"event":{"tenant_id":` + string(id) + `,"agent_id":` + string(id) + `,"session_id":` + string(id) + `,` + string(id) + `:1},"type":"event",` + string(id) + `:1,` + string(id) + `:2}` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{path}, {"-json", path}, {path + "none"}} {
		_, out, errs := runVerify(args...)
		if strings.ContainsAny(out+errs, "\x1b\u009b\u202e\x7f") {
			t.Errorf("%q: control characters in the output: %q", args, out+errs)
		}
		if args[0] == "-json" {
			var rep evidence.Report
			if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Agents[0].AgentID != nasty {
				t.Errorf("escaping changed the value (%v): %q", err, rep.Agents[0].AgentID)
			}
		}
	}
}

func TestVerifyRefusesLinkOutsideDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "evidence.jsonl")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symbolic links:", err)
	}
	var out, errOut bytes.Buffer
	if code := verifyCmd([]string{link}, &out, &errOut); code != 2 || out.Len() != 0 {
		t.Fatalf("exit %d, output %q; want 2 and no report", code, out.String())
	}
}
