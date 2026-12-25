// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AILogMon/ailogmon/internal/evidence"
)

func makeKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signing.pem")
	var out bytes.Buffer
	if err := keygen([]string{"-out", path}, &out); err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.Split(string(private), "\n")[1]; !strings.Contains(out.String(), "key ID ") || strings.Contains(out.String(), body) {
		t.Fatalf("output %q", out.String())
	}
	return path
}

func TestKeygen(t *testing.T) {
	path := makeKey(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	if err := keygen([]string{"-out", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("replaced a key")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatal("the key changed:", err)
	}
	// Only the public key exists: keep it, and leave no private key behind.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := keygen([]string{"-out", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("replaced a public key")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("half a key pair is left:", err)
	}
	if err := keygen(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("no -out")
	}
}

func TestSigningKeyFile(t *testing.T) {
	path := makeKey(t)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readSigner(path); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("not tightened: %v, %v", fi.Mode(), err)
		}
	}
	if _, err := readSigner(path + ".pub"); err == nil {
		t.Fatal("accepted a public key")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b[:len(b)-30], 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.Split(string(b), "\n")[1]
	if _, err := readSigner(path); err == nil || strings.Contains(err.Error(), body[:16]) {
		t.Fatalf("damaged key: %v", err)
	}
}

// Two real runs with one state file and a key, then the attacks on them.
func TestSignedLog(t *testing.T) {
	key, other := makeKey(t), makeKey(t)
	state := filepath.Join(t.TempDir(), "chain.json")
	path := importEvidence(t, "-events", "-signing-key", key, "-chain-state", state)
	code, out, errs := runVerify("-public-key", key+".pub", path)
	if code != 0 || errs != "" || !strings.Contains(out, "anchors 1 to 2, head") || !strings.Contains(out, "2 of 2 anchors have a signature, checked") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if code, out, _ := runVerify("-public-key", other+".pub", "-public-key", key+".pub", path); code != 0 {
		t.Fatalf("two keys: exit %d\n%s", code, out)
	}
	if code, out, _ := runVerify(path); code != 0 || !strings.Contains(out, "not checked: give -public-key") {
		t.Fatalf("no key: exit %d\n%s", code, out)
	}
	if code, _, _ := runVerify("-public-key", other+".pub", path); code != 1 {
		t.Fatalf("other key: exit %d", code)
	}
	for _, bad := range []string{key, path, key + ".none"} {
		if code, out, errs := runVerify("-public-key", bad, path); code != 2 || out != "" || errs == "" {
			t.Fatalf("%s as public key: exit %d %s", bad, code, errs)
		}
	}
	_, out, _ = runVerify("-json", "-public-key", key+".pub", path)
	var rep evidence.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.SignaturesChecked || rep.SignedAnchors != 2 || len(rep.Logs) != 1 || rep.Logs[0].LastSeq != 2 || rep.Logs[0].Head == "" {
		t.Fatalf("%+v", rep)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The first run ends with its anchor.
	i := bytes.Index(b, []byte(`"type":"session_anchor"`))
	i += bytes.IndexByte(b[i:], '\n') + 1
	if err := os.WriteFile(path, b[i:], 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runVerify(path); code != 1 || !strings.Contains(out, "anchors 1 to 1 of log") {
		t.Fatalf("first run removed: exit %d\n%s", code, out)
	}
}

// A line that a crash cut short does not swallow the next record.
func TestOutputAfterCutLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	for content, want := range map[string]bool{"": false, "{}\n": false, "{}\n{\"ty": true} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := cutShort(path, f); got != want {
			t.Errorf("%q: %v", content, got)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// The anchors say if -events was on, so events that somebody removed differ
// from events that were never written.
func TestAnchorsSayIfEventsWereWritten(t *testing.T) {
	key := makeKey(t)
	for want, flags := range map[int][]string{1: {"-events"}, 3: {}} {
		path := importEvidence(t, append(flags, "-signing-key", key)...)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var kept []byte
		for line := range bytes.Lines(b) {
			if bytes.Contains(line, []byte(`"type":"session_anchor"`)) {
				kept = append(kept, line...)
			}
		}
		if err := os.WriteFile(path, kept, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, _ := runVerify("-public-key", key+".pub", path); code != want {
			t.Errorf("flags %v, only anchors left: exit %d, want %d\n%s", flags, code, want, out)
		}
	}
}

// A run that appends after a cut line loses nothing of its own.
func TestImportAfterCutLine(t *testing.T) {
	state := filepath.Join(t.TempDir(), "chain.json")
	path := filepath.Join(t.TempDir(), "out.jsonl")
	if err := os.WriteFile(path, []byte(`{"event":{"event_id":"cu`), 0o600); err != nil {
		t.Fatal(err)
	}
	importEvidence(t, "-events", "-chain-state", state, "-out", path) // the last -out counts
	if code, out, _ := runVerify(path); code != 2 || !strings.Contains(out, "anchors 1 to 2, head") {
		t.Fatalf("exit %d, want 2 (only the cut line)\n%s", code, out)
	}
}
