// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

// SECURITY CONTEXT
// Entry Points  : command-line arguments; key files
// Trust Boundary: key files, readable only by the service user
// Data Sinks    : the two new key files; the key ID goes to stdout
// Auth Required : No - file permissions (0600)
// Sensitive Data: Yes - the private key, in clear text in a 0600 file
// Known Risks   : a copy of the private key can sign made-up anchors
// Created       : 2026-12-25

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/AILogMon/ailogmon/internal/cryptosuite"
)

// keygen makes a signing key. It never replaces a file.
func keygen(args []string, stdout io.Writer) (err error) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "file for the new private key; the public key goes to <file>.pub")
	_ = fs.Parse(args)
	if *out == "" || fs.NArg() > 0 {
		return errors.New("usage: ailogmon keygen -out FILE")
	}
	private, public, err := cryptosuite.NewSigningKey()
	if err != nil {
		return err
	}
	signer, err := cryptosuite.ParseSigner(private)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(*out))
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(*out)
	if err := createFile(root, name, private, 0o600); err != nil {
		return err
	}
	if err := createFile(root, name+".pub", public, 0o644); err != nil {
		return errors.Join(err, root.Remove(name)) // no half pair; this file is ours
	}
	_, err = fmt.Fprintf(stdout, "created %s and %s.pub, key ID %s\n", printable(*out), printable(*out), signer.KeyID())
	return err
}

func createFile(root *os.Root, name string, b []byte, mode os.FileMode) error {
	return createWith(root, name, mode, func(f *os.File) error {
		_, err := f.Write(b)
		return err
	})
}

// createWith lets write fill a new file, and removes it again if that fails.
func createWith(root *os.Root, name string, mode os.FileMode, write func(*os.File) error) error {
	// [SECURE]: O_EXCL fails if the name exists, also as a link.
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, mode)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, root.Remove(name))
	}
	return nil
}

// openFile opens a file for reading.
func openFile(path string) (*os.File, error) {
	// [SECURE]: the file is opened inside its directory, so its name cannot be
	// a link to a file somewhere else.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(filepath.Base(path))
}

// readKeyFile reads a PEM file. A private key file is first made private to
// its owner; if that is not possible, it is refused.
func readKeyFile(path string, private bool) ([]byte, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if m := fi.Mode().Perm(); private && m&0o077 != 0 {
		// [SECURE]: check, change and read use one handle, so the file cannot
		// be swapped between them. Bits are only removed.
		if err := f.Chmod(m & 0o600); err != nil {
			return nil, fmt.Errorf("the key file is open to other users: %w", err)
		}
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

func readSigner(path string) (cryptosuite.Signer, error) {
	b, err := readKeyFile(path, true)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	s, err := cryptosuite.ParseSigner(b)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	return s, nil
}
