// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "baseline.json")
	if err := New(nil).Load(path); err != nil { // first start: no files yet
		t.Fatal(err)
	}
	key, err := os.ReadFile(path + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if m := mode(t, path+".key"); m != 0o600 {
		t.Errorf("mode %o", m)
	}
	l := New(nil)
	if err := l.Load(path); err != nil {
		t.Fatal(err)
	}
	l.Observe(noteEvent(t0, mailA), nil)
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path + ".key"); !bytes.Equal(key, again) {
		t.Error("key file changed after a restart")
	}
	saved, _ := os.ReadFile(path)
	_, hexKey, _ := strings.Cut(strings.TrimSpace(string(key)), ":")
	if hexKey == "" || bytes.Contains(saved, []byte(hexKey)) {
		t.Error("baseline file holds the key")
	}
	files, _ := os.ReadDir(filepath.Dir(path))
	if len(files) != 2 {
		t.Errorf("left-over files: %v", files)
	}
}

func TestKeyFileModeIsTightened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := New(nil).Load(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+".key", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := New(nil).Load(path); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, path+".key"); m != 0o600 {
		t.Errorf("mode %o", m)
	}
}

// A link may point inside the state directory, as in Kubernetes volumes, but
// not out of it: the target's mode would be changed and its content read.
func TestKeyFileLink(t *testing.T) {
	for name, tc := range map[string]struct {
		target string // relative to the state directory
		ok     bool
	}{
		"inside":  {"real.key", true},
		"outside": {filepath.Join("..", "other.key"), false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, tc.target)
			content := cryptosuite.NewFingerprintKey().Encode() + "\n"
			if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(target, 0o644); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "baseline.json")
			if err := os.Symlink(tc.target, path+".key"); err != nil {
				t.Skip("no symbolic links here:", err)
			}
			err := New(nil).Load(path)
			if (err == nil) != tc.ok {
				t.Fatalf("load: %v, want ok %v", err, tc.ok)
			}
			want := os.FileMode(0o644) // a refused target is left alone
			if tc.ok {
				want = 0o600
			}
			if m := mode(t, target); m != want {
				t.Errorf("target mode %o, want %o", m, want)
			}
			if got, _ := os.ReadFile(target); string(got) != content {
				t.Error("target was changed")
			}
		})
	}
}

func TestBadKeyFileIsAnError(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "text": "not a key\n", "cut": cryptosuite.NewFingerprintKey().Encode()[:40]} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "baseline.json")
			if err := os.WriteFile(path+".key", []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			l := New(nil)
			for op, err := range map[string]error{"load": l.Load(path), "save": l.Save(path)} {
				if err == nil {
					t.Errorf("%s accepted a malformed key file", op)
				} else if content != "" && strings.Contains(err.Error(), strings.TrimSpace(content)) {
					t.Errorf("%s: error quotes the key file: %v", op, err)
				}
			}
			if got, _ := os.ReadFile(path + ".key"); string(got) != content {
				t.Error("key file was replaced")
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		// A directory cannot be read as a file, even by root.
		path := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.Mkdir(path+".key", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := New(nil).Load(path); err == nil {
			t.Error("no error")
		}
	})
}

func TestSaveRejectsOtherKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := New(nil).Save(path); err != nil {
		t.Fatal(err)
	}
	if err := New(nil).Save(path); err == nil {
		t.Fatal("saved fingerprints that the key file does not match")
	}
}

func TestLostKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	l, at := activeWith(t, "ask "+mailA, "anyone")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".key"); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	if err := m.Load(path); err != nil {
		t.Fatal(err)
	}
	expect(t, m, at, "anyone", false)
	expect(t, m, at, "ask "+mailA, true) // as docs/baseline.md says
}

func TestConcurrentStartsShareOneKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "baseline.json")
	keys := make([]*cryptosuite.FingerprintKey, 16)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l := New(nil)
			<-start
			if err := l.Load(path); err != nil {
				t.Error(err)
				return
			}
			keys[i] = l.key
		}()
	}
	close(start)
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, k := range keys {
		if !k.Equal(keys[0]) {
			t.Fatal("two processes use different keys")
		}
	}
}
