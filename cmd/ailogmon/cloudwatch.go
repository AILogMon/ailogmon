// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"flag"
	"log"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/AILogMon/ailogmon/internal/connector/cwlogs"
)

type cloudWatchFlags struct {
	logGroup   string
	region     string
	filter     string
	all        bool
	interval   time.Duration
	lookback   time.Duration
	lag        time.Duration
	checkpoint string
}

func (c *cloudWatchFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.logGroup, "cloudwatch-log-group", "", "pull agent spans from this CloudWatch Logs group, e.g. "+cwlogs.DefaultLogGroup+" (AgentCore with Transaction Search); empty to disable")
	fs.StringVar(&c.region, "cloudwatch-region", "", "AWS Region of the log group; empty uses the AWS SDK default (AWS_REGION, profile)")
	fs.StringVar(&c.filter, "cloudwatch-filter", "", "optional CloudWatch Logs filter pattern")
	fs.BoolVar(&c.all, "cloudwatch-all", false, "keep every span, not only AgentCore and gen_ai.* spans")
	fs.DurationVar(&c.interval, "cloudwatch-interval", 30*time.Second, "time between polls")
	fs.DurationVar(&c.lookback, "cloudwatch-lookback", 15*time.Minute, "how far back to start when there is no checkpoint")
	fs.DurationVar(&c.lag, "cloudwatch-lag", 2*time.Minute, "re-read window that catches events CloudWatch makes readable late")
	fs.StringVar(&c.checkpoint, "cloudwatch-checkpoint", "cloudwatch-checkpoint.json", "file that keeps the read position; empty keeps it in memory")
}

func (c *cloudWatchFlags) poller(ctx context.Context, deliver func([]*tracepb.ResourceSpans) error) (*cwlogs.Poller, error) {
	var opts []func(*config.LoadOptions) error
	if c.region != "" {
		opts = append(opts, config.WithRegion(c.region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &cwlogs.Poller{
		Client:        cloudwatchlogs.NewFromConfig(cfg),
		LogGroup:      c.logGroup,
		FilterPattern: c.filter,
		All:           c.all,
		Lookback:      c.lookback,
		Lag:           c.lag,
		Interval:      c.interval,
		Checkpoint:    c.checkpoint,
		Deliver:       deliver,
		Logf:          log.Printf,
	}, nil
}
