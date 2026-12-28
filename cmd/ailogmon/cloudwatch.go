// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/connector/cwlogs"
)

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

type cloudWatchFlags struct {
	logGroups  listFlag
	region     string
	filter     string
	all        bool
	interval   time.Duration
	lookback   time.Duration
	lag        time.Duration
	checkpoint string
}

func (c *cloudWatchFlags) register(fs *flag.FlagSet) {
	fs.Var(&c.logGroups, "cloudwatch-log-group", "pull agent spans from this CloudWatch Logs group; repeat (or separate with commas) for several. "+
		"AgentCore agents write spans to their own group, "+cwlogs.AgentLogGroup("<agent_id>", "<endpoint_name>")+
		"; agents created before the unified span destination (and gateways, memory, built-in tools) write to "+cwlogs.SharedLogGroup)
	fs.StringVar(&c.region, "cloudwatch-region", "", "AWS Region of the log groups; empty uses the AWS SDK default (AWS_REGION, profile)")
	fs.StringVar(&c.filter, "cloudwatch-filter", "", "optional CloudWatch Logs filter pattern")
	fs.BoolVar(&c.all, "cloudwatch-all", false, "keep every span, not only AgentCore and gen_ai.* spans")
	fs.DurationVar(&c.interval, "cloudwatch-interval", 30*time.Second, "time between polls")
	fs.DurationVar(&c.lookback, "cloudwatch-lookback", 15*time.Minute, "how far back to start when there is no checkpoint")
	fs.DurationVar(&c.lag, "cloudwatch-lag", 10*time.Minute, "re-read window that catches events CloudWatch makes readable late; keep it above the longest agent span")
	fs.StringVar(&c.checkpoint, "cloudwatch-checkpoint", "cloudwatch-checkpoint.json", "file that keeps the read position; with several log groups, one file per group is made next to it; empty keeps it in memory")
}

// checkpointFor gives each log group its own checkpoint file. With one
// group the file is used as named, so existing checkpoints keep working.
func (c *cloudWatchFlags) checkpointFor(group string) string {
	if c.checkpoint == "" || len(c.logGroups) < 2 {
		return c.checkpoint
	}
	ext := filepath.Ext(c.checkpoint)
	base := strings.TrimSuffix(c.checkpoint, ext)
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		}
		return '_'
	}, strings.Trim(group, "/"))
	return base + "-" + safe + ext
}

func (c *cloudWatchFlags) pollers(ctx context.Context, deliver func([]*tracepb.ResourceSpans) error) ([]*cwlogs.Poller, error) {
	if len(c.logGroups) == 0 {
		return nil, nil
	}
	var opts []func(*config.LoadOptions) error
	if c.region != "" {
		opts = append(opts, config.WithRegion(c.region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		return nil, fmt.Errorf("no AWS Region: set -cloudwatch-region or AWS_REGION")
	}
	client := cloudwatchlogs.NewFromConfig(cfg)
	seen := map[string]bool{}
	var out []*cwlogs.Poller
	for _, g := range c.logGroups {
		cp := c.checkpointFor(g)
		if seen[g] || (cp != "" && seen["cp:"+cp]) {
			return nil, fmt.Errorf("log group %s given twice, or two groups share checkpoint %s", g, cp)
		}
		seen[g], seen["cp:"+cp] = true, true
		out = append(out, &cwlogs.Poller{
			Client:        client,
			LogGroup:      g,
			Region:        cfg.Region,
			FilterPattern: c.filter,
			All:           c.all,
			Lookback:      c.lookback,
			Lag:           c.lag,
			Interval:      c.interval,
			Checkpoint:    cp,
			Deliver:       deliver,
			Logf:          log.Printf,
		})
	}
	return out, nil
}
