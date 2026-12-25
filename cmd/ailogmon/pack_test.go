// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/evidence"
	"github.com/AILogMon/ailogmon/internal/pack"
	td "github.com/AILogMon/ailogmon/internal/testdata"
)

const otherAgent = "it's $(other)"

// packSource runs import twice, with two agents, one log and one key.
func packSource(t *testing.T, key string) (evidenceFile, decisionLog string) {
	t.Helper()
	dir := t.TempDir()
	evidenceFile, decisionLog = filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "decisions.jsonl")
	for i := range byte(2) {
		b, err := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: td.Batch(
			td.ToolSpan(10*i+1, "claims_db_read"), td.ToolSpan(10*i+2, "shell.exec"),
			td.ToolSpan(10*i+3, "tool_of_other", td.S("gen_ai.agent.id", otherAgent)))})
		if err != nil {
			t.Fatal(err)
		}
		in := filepath.Join(dir, "in.pb")
		if err := os.WriteFile(in, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := importFiles([]string{"-profiles", "../../examples/profiles", "-out", evidenceFile, "-events", "-signing-key", key,
			"-chain-state", filepath.Join(dir, "chain.json"), "-decision-log", decisionLog, in}); err != nil {
			t.Fatal(err)
		}
	}
	return evidenceFile, decisionLog
}

func runPack(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := packCmd(args, &out, &errs)
	return code, out.String(), errs.String()
}

func unpack(t *testing.T, path string) string {
	t.Helper()
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	dir := t.TempDir()
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f.Name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPackCommand(t *testing.T) {
	key := makeKey(t)
	ev, log := packSource(t, key)
	for _, agent := range []string{td.AgentARN, otherAgent} {
		out := filepath.Join(t.TempDir(), "pack.zip")
		code, text, errs := runPack("-agent", agent, "-from", "2020-01-01", "-to", "2100-01-01T08:00:00+08:00", "-profiles", "../../examples/profiles",
			"-decision-log", log, "-public-key", key+".pub", "-signing-key", key, "-out", out, ev)
		if code != 0 || !strings.HasPrefix(text, "VERIFIED\n") || errs != "" {
			t.Fatalf("exit %d\n%s%s", code, text, errs)
		}
		if fi, err := os.Stat(out); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, %v", fi.Mode(), err)
		}
		code, text, errs = runVerify("-pack", out, "-public-key", key+".pub")
		if code != 0 || !strings.Contains(text, "Signature of the pack: valid") || !strings.Contains(text, "Only a scope was checked: tenant \"default\"") {
			t.Fatalf("exit %d\n%s%s", code, text, errs)
		}
		if code, text, _ := runVerify("-pack", out, "-json"); code != 0 || !strings.Contains(text, `"signature": "not checked"`) || !strings.Contains(text, `"result": "VERIFIED"`) {
			t.Fatalf("exit %d\n%s", code, text)
		}

		// The commands that the report prints work after unzip.
		dir := unpack(t, out)
		report, err := os.ReadFile(filepath.Join(dir, "report.html"))
		if err != nil {
			t.Fatal(err)
		}
		cmds := regexp.MustCompile(`(?m)ailogmon (verify .*\.jsonl)`).FindAllStringSubmatch(html.UnescapeString(string(report)), -1)
		if len(cmds) != 2 {
			t.Fatalf("commands %q", cmds)
		}
		for _, c := range cmds {
			line := strings.ReplaceAll(c[1], "FILE", key+".pub")
			args := strings.Fields(line)
			if sh, err := exec.LookPath("sh"); err == nil { // so that the quotes count
				b, err := exec.Command(sh, "-c", `printf '%s\n' `+line).Output()
				if err != nil {
					t.Fatal(err)
				}
				args = strings.Split(strings.TrimSpace(string(b)), "\n")
			}
			args[len(args)-1] = filepath.Join(dir, args[len(args)-1])
			if code, text, errs := runVerify(args[1:]...); code != 0 {
				t.Fatalf("%s: exit %d\n%s%s", line, code, text, errs)
			}
		}
		evidence, err := os.ReadFile(filepath.Join(dir, "evidence.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		if own := agent == otherAgent; bytes.Contains(evidence, []byte("tool_of_other")) != own || bytes.Contains(evidence, []byte("shell.exec")) == own {
			t.Errorf("wrong events for %q:\n%s", agent, evidence)
		}

		// The pack is never replaced.
		before, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if code, _, errs := runPack("-agent", agent, "-out", out, ev); code != 2 || !strings.Contains(errs, "exists already") {
			t.Fatalf("exit %d %s", code, errs)
		}
		if after, err := os.ReadFile(out); err != nil || !bytes.Equal(before, after) {
			t.Fatal("the pack changed", err)
		}
	}
}

func TestPackOfTamperedFile(t *testing.T) {
	ev, _ := packSource(t, makeKey(t))
	b, err := os.ReadFile(ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ev, bytes.Replace(b, []byte("claims_db_read"), []byte("claims_db_reed"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "pack.zip")
	if code, text, errs := runPack("-agent", td.AgentARN, "-out", out, ev); code != 1 || !strings.HasPrefix(text, "TAMPERED\n") {
		t.Fatalf("exit %d\n%s%s", code, text, errs)
	}
	if code, text, _ := runVerify("-pack", out); code != 1 || !strings.Contains(text, "The source files were TAMPERED then") {
		t.Fatalf("exit %d\n%s", code, text)
	}
}

func TestPackErrors(t *testing.T) {
	ev, log := packSource(t, makeKey(t))
	out := filepath.Join(t.TempDir(), "pack.zip")
	for name, args := range map[string][]string{
		"no agent":        {"-out", out, ev},
		"no out":          {"-agent", td.AgentARN, ev},
		"no file":         {"-agent", td.AgentARN, "-out", out},
		"bad date":        {"-agent", td.AgentARN, "-from", "yesterday", "-out", out, ev},
		"empty period":    {"-agent", td.AgentARN, "-from", "2026-01-02", "-to", "2026-01-02", "-out", out, ev},
		"unknown agent":   {"-agent", "none", "-out", out, ev},
		"old period":      {"-agent", td.AgentARN, "-to", "2020-01-01", "-out", out, ev},
		"no evidence":     {"-agent", td.AgentARN, "-out", out, ev + ".none"},
		"directory":       {"-agent", td.AgentARN, "-out", out, filepath.Dir(ev)},
		"no profiles":     {"-agent", td.AgentARN, "-profiles", ev + ".none", "-out", out, ev},
		"no key":          {"-agent", td.AgentARN, "-public-key", ev, "-out", out, ev},
		"no signing key":  {"-agent", td.AgentARN, "-signing-key", ev + ".none", "-out", out, ev},
		"no decision log": {"-agent", td.AgentARN, "-decision-log", log + ".none", "-out", out, ev},
	} {
		if code, _, errs := runPack(args...); code != 2 || errs == "" {
			t.Errorf("%s: exit %d %s", name, code, errs)
		}
	}
	if left, err := filepath.Glob(filepath.Join(filepath.Dir(out), "*")); err != nil || len(left) > 0 {
		t.Errorf("left behind: %v %v", left, err)
	}
	for _, args := range [][]string{{"-pack", ev}, {"-pack", ev, ev}, {"-pack", ev, "-agent", "a"}, {"-from", "2026-01-02", "-to", "2026-01-01", ev}} {
		if code, _, errs := runVerify(args...); code != 2 || errs == "" {
			t.Errorf("%q: exit %d %s", args, code, errs)
		}
	}
	if code, _, _ := runPack("-h"); code != 0 {
		t.Error("help fails")
	}
}

// A write that fails halfway leaves no file.
func TestCreateWithFails(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := createWith(root, "f", 0o600, func(f *os.File) error {
		if _, err := f.WriteString("half"); err != nil {
			return err
		}
		return io.ErrShortWrite
	}); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(dir, "f")); !os.IsNotExist(err) {
		t.Fatal("a partial file is left", err)
	}
}

func TestPublish(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pack.zip")
	files := func() (names []string) {
		t.Helper()
		found, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			names = append(names, f.Name())
		}
		return names
	}
	half := func(f *os.File) error {
		if _, err := f.WriteString("half"); err != nil {
			return err
		}
		if got := files(); len(got) != 1 || !strings.HasSuffix(got[0], ".tmp") {
			return fmt.Errorf("files while writing: %q", got)
		}
		return nil
	}

	if err := publish(path, func(f *os.File) error { return errors.Join(half(f), io.ErrShortWrite) }); err == nil || err.Error() != io.ErrShortWrite.Error() {
		t.Errorf("write error: %v", err)
	}
	if got := files(); len(got) > 0 {
		t.Errorf("left after an error: %q", got)
	}

	// A signal while write still works. Without a handler it ends this test.
	if runtime.GOOS != "windows" { // which cannot send one to a process
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
			never := make(chan struct{})
			err := publish(path, func(f *os.File) error {
				if err := errors.Join(half(f), self.Signal(sig)); err != nil {
					return err
				}
				<-never
				return nil
			})
			close(never)
			if err == nil || !strings.Contains(err.Error(), "interrupted") {
				t.Errorf("%v: %v", sig, err)
			}
			if got := files(); len(got) > 0 {
				t.Errorf("left after %v: %q", sig, got)
			}
		}
	}

	// Somebody else takes the name while write works.
	if err := publish(path, func(f *os.File) error {
		return errors.Join(half(f), os.WriteFile(path, []byte("other"), 0o600))
	}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("taken name: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "other" || len(files()) != 1 {
		t.Errorf("the other file: %q %v, files %q", b, err, files())
	}
	if err := publish(path, func(*os.File) error { t.Error("work for nothing"); return nil }); !errors.Is(err, fs.ErrExist) {
		t.Error(err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := publish(path, half); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "half" || len(files()) != 1 {
		t.Errorf("%q %v, files %q", b, err, files())
	}
}

// Approvals before the first session, or after the last one, are evidence too.
func TestPackOfOnlyApprovals(t *testing.T) {
	key := makeKey(t)
	ev, log := packSource(t, key)
	signer, err := readSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := evidence.OpenDecisionLog(log, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(evidence.Decision{Time: time.Date(2090, 1, 2, 0, 0, 0, 0, time.UTC), Action: evidence.ActionBaselineApprove,
		TenantID: "default", AgentID: otherAgent, By: "somebody", Reason: "r", Items: []string{"tool=x"}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "pack.zip")
	if code, text, errs := runPack("-agent", otherAgent, "-from", "2090-01-01", "-decision-log", log, "-public-key", key+".pub", "-signing-key", key, "-out", out, ev); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, text, errs)
	}
	if code, text, errs := runVerify("-pack", out, "-public-key", key+".pub"); code != 0 || !strings.Contains(text, "The scope has only decisions, such as approvals") {
		t.Fatalf("exit %d\n%s%s", code, text, errs)
	}
	dir := unpack(t, out)
	report, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"holds approvals or other decisions, but no sessions", "somebody", " evidence.jsonl decisions.jsonl\n"} {
		if !strings.Contains(string(report), want) {
			t.Errorf("the report does not say %q", want)
		}
	}
	if code, text, _ := runVerify("-public-key", key+".pub", "-tenant", "default", "-agent", otherAgent, "-from", "2090-01-01",
		filepath.Join(dir, "evidence.jsonl"), filepath.Join(dir, "decisions.jsonl")); code != 0 {
		t.Fatalf("exit %d\n%s", code, text)
	}
}

func TestPackTextWarnsOfUnsignedRecords(t *testing.T) {
	for _, unsigned := range []bool{true, false} {
		var b bytes.Buffer
		packText(&b, &pack.Info{Signature: "valid", RecordsUnsigned: unsigned})
		if strings.Contains(b.String(), "THE RECORDS THEMSELVES ARE UNSIGNED") != unsigned {
			t.Errorf("%v: %s", unsigned, b.String())
		}
	}
}
