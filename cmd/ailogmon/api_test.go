// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAPIKeyRefused(t *testing.T) {
	path := importEvidence(t, "-events")
	good := strings.Repeat("r", minReadKey)
	for name, c := range map[string]struct{ read, ingest, want string }{
		"no key":          {"", "", "set AILOGMON_READ_KEY"},
		"short":           {good[1:], "", "at least 32"},
		"space":           {good + " x", "", "without spaces"},
		"ingest key":      {good, good, "must not be the same"},
		"ingest key line": {good, good + "\n", "must not be the same"},
	} {
		t.Setenv(readKeyEnv, c.read)
		t.Setenv("AILOGMON_API_KEY", c.ingest)
		err := api([]string{"-evidence", path, "-tenant", "default", "-listen", "127.0.0.1:0"}, func(net.Addr) { t.Errorf("%s: started", name) })
		if err == nil || !strings.Contains(err.Error(), c.want) || c.read != "" && strings.Contains(err.Error(), c.read) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPIArguments(t *testing.T) {
	path := importEvidence(t)
	t.Setenv(readKeyEnv, strings.Repeat("r", minReadKey))
	for want, args := range map[string][]string{
		"usage":                  {"-tenant", "t"},
		"usage: ailogmon api":    {"-evidence", path, "-tenant", "t", "more"},
		"-tenant is required":    {"-evidence", path},
		"out of range":           {"-evidence", path, "-tenant", "t", "-max-mib", "0"},
		"go together":            {"-evidence", path, "-tenant", "t", "-tls-cert", "x"},
		"no such file":           {"-evidence", path + "x", "-tenant", "t"},
		"no such file or direct": {"-evidence", path, "-tenant", "t", "-decision-log", path + "x"},
		"public key":             {"-evidence", path, "-tenant", "t", "-public-key", path},
	} {
		if err := api(args, func(net.Addr) { t.Errorf("%q: started", args) }); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// The command serves an imported file, over TLS too, until SIGTERM.
func TestAPIServesUntilSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGTERM")
	}
	path := importEvidence(t, "-events")
	key := strings.Repeat("r", minReadKey)
	t.Setenv(readKeyEnv, key)
	t.Setenv("AILOGMON_API_KEY", "ingest")

	// A certificate for 127.0.0.1, borrowed from httptest.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	cert := ts.TLS.Certificates[0]
	ts.Close()
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for file, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]}, keyFile: {Type: "PRIVATE KEY", Bytes: der}} {
		if err := os.WriteFile(file, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())

	for _, c := range []struct {
		scheme string
		flags  []string
		warns  bool
	}{
		{"http", []string{"-listen", "127.0.0.1:0"}, false},
		{"http", []string{"-listen", "0.0.0.0:0"}, true},
		{"https", []string{"-listen", "0.0.0.0:0", "-tls-cert", certFile, "-tls-key", keyFile, "-tls-min-version", "1.3"}, false},
	} {
		var logged bytes.Buffer // read only after api returned
		log.SetOutput(&logged)
		addr, done := make(chan net.Addr, 1), make(chan error, 1)
		go func() {
			done <- api(append([]string{"-evidence", path, "-tenant", "default"}, c.flags...), func(a net.Addr) { addr <- a })
		}()
		var port string
		select {
		case a := <-addr:
			_, port, _ = net.SplitHostPort(a.String())
		case err := <-done:
			t.Fatal(err)
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		get := func(key string) (int, string) {
			req, err := http.NewRequest("GET", c.scheme+"://127.0.0.1:"+port+"/v1/findings", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+key)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
		if code, _ := get("ingest"); code != 401 {
			t.Errorf("the ingest key: %d", code)
		}
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if code, body := get(key); code == 200 && strings.Contains(body, `"rule":"undeclared_tool"`) {
				break
			} else if time.Now().After(end) {
				t.Fatalf("%d %s", code, body)
			}
		}
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err := self.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%v: %v", c.flags, err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("did not stop")
		}
		log.SetOutput(os.Stderr)
		if got := strings.Contains(logged.String(), "without TLS"); got != c.warns {
			t.Errorf("%v: warning %v, log:\n%s", c.flags, got, &logged)
		}
	}
}
