// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"flag"
	"testing"
)

func TestCloudWatchLogGroups(t *testing.T) {
	var c cloudWatchFlags
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	c.register(fs)
	if err := fs.Parse([]string{
		"-cloudwatch-log-group", "/aws/bedrock-agentcore/runtimes/claims-AbC123-DEFAULT",
		"-cloudwatch-log-group", "aws/spans,/aws/bedrock-agentcore/runtimes/hr-XyZ789-prod",
		"-cloudwatch-checkpoint", "/var/lib/ailogmon/cw.json",
		"-cloudwatch-region", "ap-southeast-1",
	}); err != nil {
		t.Fatal(err)
	}
	if len(c.logGroups) != 3 {
		t.Fatalf("groups %v", c.logGroups)
	}
	if got := c.checkpointFor(c.logGroups[0]); got != "/var/lib/ailogmon/cw-aws_bedrock-agentcore_runtimes_claims-AbC123-DEFAULT.json" {
		t.Fatalf("checkpoint %s", got)
	}
	ps, err := c.pollers(context.Background(), nil)
	if err != nil || len(ps) != 3 || ps[1].LogGroup != "aws/spans" || ps[1].Region != "ap-southeast-1" || ps[1].Checkpoint != "/var/lib/ailogmon/cw-aws_spans.json" {
		t.Fatalf("pollers %v %v", ps, err)
	}
	// One group keeps the checkpoint name as given.
	one := cloudWatchFlags{logGroups: listFlag{"aws/spans"}, checkpoint: "cw.json"}
	if one.checkpointFor("aws/spans") != "cw.json" {
		t.Fatal("single group must keep its checkpoint name")
	}
	dup := cloudWatchFlags{logGroups: listFlag{"aws/spans", "aws/spans"}, checkpoint: "cw.json", region: "ap-southeast-1"}
	if _, err := dup.pollers(context.Background(), nil); err == nil {
		t.Fatal("want duplicate group error")
	}
}
