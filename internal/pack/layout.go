// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package pack

// SECURITY CONTEXT
// Entry Points  : openZip, checkLayout (a zip file from anybody)
// Trust Boundary: every byte of the zip file is untrusted
// Data Sinks    : none
// Auth Required : No - an offline check
// Sensitive Data: No - only the structure of the zip file
// Known Risks   : the same content can be compressed in more than one way
// Created       : 2026-12-25

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

var errLayout = errors.New("the zip file is not laid out as AILogMon writes it, so it can hold data that is not shown")

const (
	endLen     = 22 // bytes of the end record, without a comment
	endMark    = "PK\x05\x06"
	maxComment = 1<<16 - 1
	// The locator of 64-bit records stands right before the end record.
	locatorLen  = 20
	locatorMark = "PK\x06\x07"
	// maxDirectory is more than Write needs: 46 bytes and a short name each.
	maxDirectory = maxEntries * 100
)

// openZip opens a zip file after a look at its end record, which must be the
// last thing in the file. zip.Reader itself does not limit the entries.
func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	tail := make([]byte, min(size, endLen+maxComment))
	if n, err := r.ReadAt(tail, size-int64(len(tail))); n < len(tail) {
		return nil, err
	}
	end := tail[max(0, len(tail)-endLen):]
	if !bytes.HasPrefix(end, []byte(endMark)) {
		if bytes.Contains(tail, []byte(endMark)) {
			return nil, errLayout // a comment, or more data after the end
		}
		return nil, zip.ErrFormat
	}
	if len(end) < endLen {
		return nil, zip.ErrFormat
	}
	le := binary.LittleEndian
	if le.Uint16(end[10:]) > maxEntries {
		return nil, fmt.Errorf("the zip file has more than %d entries", maxEntries)
	}
	directory, start := int64(le.Uint32(end[12:])), int64(le.Uint32(end[16:]))
	// [SECURE]: zip.Reader reads all entries it finds from start on, whatever
	// their number in the end record is.
	if directory > maxDirectory || start+directory+endLen != size {
		return nil, errLayout
	}
	// [SECURE]: a 64-bit locator could send zip.Reader to another directory of
	// any length. Go before 1.27 follows it if the size here is 65535.
	if before := tail[:len(tail)-endLen]; len(before) >= locatorLen && bytes.HasPrefix(before[len(before)-locatorLen:], []byte(locatorMark)) {
		return nil, errLayout
	}
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	z.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser {
		in := bufio.NewReader(r)
		return &wholeReader{flate.NewReader(in), in}
	})
	return z, nil
}

// wholeReader fails if there is data left after the end of the compressed one.
type wholeReader struct {
	io.ReadCloser
	in *bufio.Reader // flate reads no byte too many from it
}

func (w *wholeReader) Read(p []byte) (int, error) {
	n, err := w.ReadCloser.Read(p)
	if err == io.EOF {
		if _, more := w.in.ReadByte(); more != io.EOF {
			err = errLayout
		}
	}
	return n, err
}

// number returns n in four bytes. One that does not fit becomes the largest,
// which a pack never has.
func number(n int64) []byte {
	v := uint32(math.MaxUint32)
	if n >= 0 && n < math.MaxUint32 {
		v = uint32(n)
	}
	return binary.LittleEndian.AppendUint32(nil, v)
}

// checkLayout returns errLayout if there is a byte in the zip file that Write
// would not have written for these entries, apart from their compressed data.
// size is that of the whole file.
func checkLayout(r io.ReaderAt, size int64, files []*zip.File) error {
	le := binary.LittleEndian
	at := int64(0)
	is := func(want []byte) error {
		got := make([]byte, len(want))
		n, err := r.ReadAt(got, at)
		if n < len(got) && err != io.EOF {
			return err
		}
		if !bytes.Equal(got, want) {
			return errLayout
		}
		at += int64(len(want))
		return nil
	}
	// Version 2.0, sizes after the data, Deflate, no time.
	const kind = "\x14\x00\x08\x00\x08\x00\x00\x00\x00\x00"
	zeros := make([]byte, 12)
	var directory []byte
	for _, f := range files {
		if f.CompressedSize64 > math.MaxUint32 || f.UncompressedSize64 > math.MaxUint32 {
			return errLayout
		}
		// The length of the name in two bytes, then that of the extra field: 0.
		name := number(int64(len(f.Name)))
		sums := le.AppendUint32(nil, f.CRC32)
		sums = le.AppendUint32(sums, uint32(f.CompressedSize64))
		sums = le.AppendUint32(sums, uint32(f.UncompressedSize64))

		directory = append(directory, "PK\x01\x02\x14\x00"+kind...)
		directory = append(append(directory, sums...), name...)
		directory = append(directory, zeros[:10]...) // no comment, disk or attributes
		directory = append(append(directory, number(at)...), f.Name...)

		if err := is([]byte("PK\x03\x04" + kind + string(zeros) + string(name) + f.Name)); err != nil {
			return err
		}
		at += int64(f.CompressedSize64)
		if err := is(append([]byte("PK\x07\x08"), sums...)); err != nil {
			return err
		}
	}
	count := number(int64(len(files)))[:2] // openZip limits it
	end := append([]byte(endMark), 0, 0, 0, 0)
	end = append(append(end, count...), count...)
	end = append(end, number(int64(len(directory)))...)
	end = append(append(end, number(at)...), 0, 0)
	if err := is(append(directory, end...)); err != nil {
		return err
	}
	// [SECURE]: openZip saw an end record at the end of the file, but not
	// that it is this one. A second directory further on can list the same
	// entries, with other data before it.
	if at != size {
		return errLayout
	}
	return nil
}
