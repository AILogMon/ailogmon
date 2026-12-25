// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

// Command ailogmon monitors AI agents from their OpenTelemetry traces.
//
//	ailogmon serve   receive OTLP over gRPC (4317) and HTTP (4318)
//	ailogmon import  analyse OTLP JSON or protobuf files, or forward them
//	ailogmon baseline  list learned baselines or approve pending behaviour
//	ailogmon verify  check evidence files offline
//	ailogmon keygen  create a key that signs session anchors
//
// Run "ailogmon <command> -h" for flags.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "import":
		err = importFiles(os.Args[2:])
	case "health":
		err = health(os.Args[2:])
	case "baseline":
		err = baselineCmd(os.Args[2:])
	case "verify":
		os.Exit(verifyCmd(os.Args[2:], os.Stdout, os.Stderr))
	case "keygen":
		err = keygen(os.Args[2:], os.Stdout)
	case "version", "-version", "--version":
		fmt.Println("ailogmon", version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ailogmon:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: ailogmon <command> [flags]

commands:
  serve    receive agent traces over OTLP/gRPC and OTLP/HTTP and report findings
  import   analyse OTLP trace files (JSON or protobuf), or forward them to a server
  baseline list learned baselines, or approve pending behaviour
  verify   check the hash chains in evidence files written by serve or import
  keygen   create a key pair to sign session anchors with
  health   check that a running server answers (for container health checks)
  version  print the version
`)
}
