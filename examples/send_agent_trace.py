# SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1
"""Send a short agent session to a running `ailogmon serve`, using the real
OpenTelemetry Python SDK and OTLP/HTTP exporter, shaped like an AgentCore
agent: two allowed tool calls, then an email to an outside address.

    pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-http
    python examples/send_agent_trace.py
"""
import os

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

ENDPOINT = os.environ.get("AILOGMON_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
KEY = os.environ.get("AILOGMON_KEY", "devkey")
AGENT_ARN = "arn:aws:bedrock-agentcore:ap-southeast-1:111122223333:runtime/claims_triage-AbCdEf1234"

resource = Resource.create({
    # The resource attributes AgentCore Runtime sets by default.
    "service.name": "claims_triage.DEFAULT",
    "cloud.provider": "aws",
    "cloud.platform": "aws_bedrock_agentcore",
    "cloud.region": "ap-southeast-1",
    "cloud.resource_id": AGENT_ARN,
})
provider = TracerProvider(resource=resource)
provider.add_span_processor(SimpleSpanProcessor(
    OTLPSpanExporter(endpoint=ENDPOINT, headers={"Authorization": f"Bearer {KEY}"})))
tracer = provider.get_tracer("ailogmon-example")

common = {"session.id": "demo-session-1", "aws.agentcore.runtime.version": "1.4.0"}

with tracer.start_as_current_span("invoke_agent claims_triage", attributes={**common, "gen_ai.operation.name": "invoke_agent"}):
    for tool, extra in [
        ("claims_db_read", {"ailogmon.data.class": "confidential", "ailogmon.resource.action": "read"}),
        ("queue_assign", {"ailogmon.data.class": "internal", "ailogmon.resource.action": "write"}),
        ("email_send", {"ailogmon.data.class": "confidential", "ailogmon.resource.action": "send",
                        "ailogmon.resource.uri": "mailto:someone@gmail.com"}),
    ]:
        with tracer.start_as_current_span(f"execute_tool {tool}", attributes={
                **common, **extra, "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": tool}):
            pass

provider.shutdown()
print("sent 4 spans to", ENDPOINT)
