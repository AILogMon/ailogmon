// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package readapi

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/AILogMon/ailogmon/internal/evidence"
)

const (
	pollEvery = time.Second
	// tailLen is how many bytes before the read position must stay the same.
	tailLen = 256
)

// openRegular opens a file for reading only.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	// [SECURE]: the file is opened inside its directory, so its name cannot be
	// a link to a file somewhere else.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	name := filepath.Base(path)
	fi, err := root.Stat(name)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, errors.New("not a regular file") // opening a pipe would block
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	if fi, err = f.Stat(); err != nil {
		return nil, nil, errors.Join(err, f.Close())
	}
	return f, fi, nil
}

// follower reads one evidence file as it grows. It opens the file for each
// poll, so it also finds a new file under the same name.
type follower struct {
	store    *store
	path     string
	file     int
	last     os.FileInfo // at the poll before
	offset   int64
	tail     []byte // the bytes before offset
	skipping bool   // inside a line that is too long
	state    fileState
	again    bool // read from the start: a file before this one was read again
	reread   bool // the last poll read from the start again
}

func (f *follower) reset(changed bool) {
	if changed {
		log.Printf("evidence file %q was truncated or replaced: reading it again", f.path)
	}
	f.offset, f.tail, f.skipping, f.state = 0, nil, false, fileState{}
	f.again, f.reread = false, true
	f.store.forget(f.file, changed)
}

func (f *follower) advance(b []byte) {
	f.offset += int64(len(b))
	f.tail = append(f.tail[:0], b[max(0, len(b)-tailLen):]...)
}

// poll reads what is new. The size of br's buffer limits a line.
func (f *follower) poll(ctx context.Context, br *bufio.Reader) {
	f.reread = false
	err := f.read(ctx, br)
	if err != nil && !f.state.unavailable && ctx.Err() == nil {
		log.Printf("evidence file %q cannot be read: %v", f.path, err)
	}
	f.state.unavailable = err != nil
	f.store.setFile(f.file, f.state)
}

func (f *follower) read(ctx context.Context, br *bufio.Reader) error {
	h, fi, err := openRegular(f.path)
	if err != nil {
		return err
	}
	defer h.Close()
	if f.last != nil {
		same := os.SameFile(f.last, fi)
		if same && !f.again && f.state.loaded && fi.Size() == f.last.Size() && fi.ModTime().Equal(f.last.ModTime()) {
			return nil
		}
		// A file can also be cut and grow again between two polls.
		tail := make([]byte, len(f.tail))
		if same && fi.Size() >= f.offset {
			if _, err := h.ReadAt(tail, f.offset-int64(len(tail))); err != nil && err != io.EOF {
				return err
			}
		}
		if changed := !same || fi.Size() < f.offset || !bytes.Equal(tail, f.tail); changed || f.again {
			f.reset(changed)
		}
	}
	f.last = fi
	br.Reset(io.NewSectionReader(h, f.offset, fi.Size()-f.offset))
	for ctx.Err() == nil {
		part, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			if !f.skipping {
				f.store.addLine(f.file, bytes.TrimSpace(part))
			}
			f.skipping = false
			f.advance(part)
		case errors.Is(err, bufio.ErrBufferFull):
			// [SECURE]: a line is never held beyond the buffer.
			if !f.skipping {
				f.store.skip()
			}
			f.skipping = true
			f.advance(part)
		case err == io.EOF:
			if f.skipping && len(part) > 0 {
				f.advance(part)
			}
			// The rest of a line that is not finished is read again next time.
			f.state.loaded, f.state.unfinished = true, f.skipping || len(part) > 0
			return nil
		default:
			f.state.loaded = false // so that the next poll tries again
			return err
		}
	}
	return ctx.Err()
}

// pollAll polls the files in their order. Records count as newer the later
// they are read, so when a file is read again, those after it are too.
// Otherwise its old records would push out the newest ones.
func pollAll(ctx context.Context, br *bufio.Reader, fs []*follower) {
	again := false
	for _, f := range fs {
		f.again = f.again || again
		f.poll(ctx, br)
		again = again || f.reread
	}
}

// Follow reads the evidence files until ctx ends.
func (s *Server) Follow(ctx context.Context) {
	br := bufio.NewReaderSize(nil, evidence.DefaultMaxLine)
	fs := make([]*follower, len(s.cfg.Evidence))
	for i, path := range s.cfg.Evidence {
		fs[i] = &follower{store: s.store, path: path, file: i}
	}
	every(ctx, pollEvery, func() { pollAll(ctx, br, fs) })
}

// every calls f now, and again d after each call ended, until ctx ends.
func every(ctx context.Context, d time.Duration, f func()) {
	for ctx.Err() == nil {
		f()
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
}
