// SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
// SPDX-License-Identifier: BUSL-1.1

package receiver

import (
	"context"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	// Registers the gzip codec: the OpenTelemetry Collector compresses with gzip by default.
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type grpcTraces struct {
	coltracepb.UnimplementedTraceServiceServer
	r *Receiver
}

func (g *grpcTraces) Export(ctx context.Context, req *coltracepb.ExportTraceServiceRequest) (*coltracepb.ExportTraceServiceResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	first := func(k string) string {
		if v := md.Get(k); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	tenant, ok := g.r.tenantForKey(first("x-ailogmon-key"), first("authorization"))
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "unauthorized")
	}
	if err := g.r.Traces(tenant, req.GetResourceSpans()); err != nil {
		return nil, status.Error(codes.Unavailable, "processing failed")
	}
	return &coltracepb.ExportTraceServiceResponse{}, nil
}

// GRPCServer returns an OTLP/gRPC server for the trace service.
func (r *Receiver) GRPCServer(opts ...grpc.ServerOption) *grpc.Server {
	opts = append([]grpc.ServerOption{grpc.MaxRecvMsgSize(maxBody)}, opts...)
	s := grpc.NewServer(opts...)
	coltracepb.RegisterTraceServiceServer(s, &grpcTraces{r: r})
	return s
}
