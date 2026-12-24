// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package baseline

// SECURITY CONTEXT
// Entry Points  : the key file next to the baseline file
// Trust Boundary: the state directory, writable only by the service user
// Data Sinks    : <baseline-file>.key
// Auth Required : No - file permissions (0600)
// Sensitive Data: Yes - the fingerprint key, in clear text in a 0600 file
// Known Risks   : a copy of both files allows guessing of redacted values
// Created       : 2026-12-24

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

// keyPath names the key file of a baseline file.
func keyPath(baselineFile string) string { return baselineFile + ".key" }

// readKey reads a key file and makes it private to its owner.
func readKey(path string) (*cryptosuite.FingerprintKey, error) {
	// [SECURE]: the file is opened once, and only inside its directory. The
	// mode check, the mode change and the read all use that handle, so the
	// file cannot be swapped between them or be a link to somewhere else.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("open baseline key file %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if m := fi.Mode().Perm(); m&0o077 != 0 {
		// A restored backup or a volume mount can loosen the mode. Bits are
		// only removed: Windows cannot make a file writable through a handle
		// that was opened for reading.
		if err := f.Chmod(m & 0o600); err != nil {
			return nil, fmt.Errorf("baseline key file is open to other users: %w", err)
		}
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	k, err := cryptosuite.ParseFingerprintKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// ensureKey returns the key in the file at path. If there is no file it
// creates one that holds k. Any other problem is an error: a silent new key
// would make every redacted value look new.
func ensureKey(path string, k *cryptosuite.FingerprintKey) (*cryptosuite.FingerprintKey, error) {
	got, err := readKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return got, err
	}
	dir := filepath.Dir(path)
	if err := makeStateDir(path); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(k.Encode() + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	// [SECURE]: a hard link appears with its full content and fails if the
	// name is taken, so of two processes starting together one creates the
	// key and the other reads that same key.
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create baseline key file: %w", err)
	}
	return readKey(path)
}
