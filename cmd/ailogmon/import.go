// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/AILogMon/ailogmon/internal/otlpfile"
)

func importFiles(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	var ef engineFlags
	ef.register(fs)
	to := fs.String("to", "", "forward to a running ailogmon at this OTLP/HTTP URL (e.g. http://host:4318) instead of analysing locally")
	keyEnv := fs.String("key-env", "AILOGMON_API_KEY", "environment variable holding the API key, with -to")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage: ailogmon import [flags] FILE...

Reads OTLP trace files: OTLP/JSON (one request per line, as the OTel
Collector file exporter writes, or one document per file) or OTLP protobuf
(length-prefixed, as the file exporter's proto format writes, or a single
message). Lines holding logs or metrics are skipped.

`)
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("no files given")
	}

	var handle func(*coltracepb.ExportTraceServiceRequest) error
	var finish func() error
	if *to != "" {
		url := strings.TrimSuffix(*to, "/")
		if !strings.HasSuffix(url, "/v1/traces") {
			url += "/v1/traces"
		}
		key := os.Getenv(*keyEnv)
		if key == "" {
			return fmt.Errorf("set %s to the server's API key", *keyEnv)
		}
		client := &http.Client{Timeout: 30 * time.Second}
		handle = func(req *coltracepb.ExportTraceServiceRequest) error {
			body, err := proto.Marshal(req)
			if err != nil {
				return err
			}
			hr, _ := http.NewRequest("POST", url, bytes.NewReader(body))
			hr.Header.Set("Content-Type", "application/x-protobuf")
			hr.Header.Set("Authorization", "Bearer "+key)
			resp, err := client.Do(hr)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				return fmt.Errorf("server returned %s", resp.Status)
			}
			return nil
		}
		finish = func() error { return nil }
	} else {
		eng, err := ef.build()
		if err != nil {
			return err
		}
		defer eng.closer.Close()
		handle = func(req *coltracepb.ExportTraceServiceRequest) error {
			return eng.pipeline.Traces(ef.tenant, req.GetResourceSpans())
		}
		finish = func() error {
			anchors, err := eng.chain.CloseIdle(0, time.Now())
			for _, a := range anchors {
				eng.out.Anchor(a)
			}
			if eng.baseline != nil {
				// Files may hold any period: close every session.
				eng.baseline.CloseIdle(0, time.Now().AddDate(100, 0, 0))
			}
			if serr := eng.saveBaseline(); serr != nil && err == nil {
				err = serr
			}
			return err
		}
	}

	total := 0
	for _, path := range fs.Args() {
		n := 0
		err := otlpfile.ReadFile(path, func(req *coltracepb.ExportTraceServiceRequest) error {
			for _, rs := range req.GetResourceSpans() {
				for _, ss := range rs.GetScopeSpans() {
					n += len(ss.GetSpans())
				}
			}
			return handle(req)
		})
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(os.Stderr, "%s: %d spans\n", path, n)
		total += n
	}
	fmt.Fprintf(os.Stderr, "imported %d spans\n", total)
	return finish()
}
