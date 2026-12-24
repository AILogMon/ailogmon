# Getting agent traces into AILogMon

AILogMon reads OpenTelemetry traces. Anything that can produce OTLP trace data can feed it.

| Source | How |
| --- | --- |
| Agent or SDK exporting OTLP/gRPC | Point the exporter at `ailogmon:4317` with metadata `authorization: Bearer <key>` |
| Agent or SDK exporting OTLP/HTTP | `http://ailogmon:4318/v1/traces`, `application/x-protobuf` or `application/json`, gzip allowed, header `Authorization: Bearer <key>` |
| OpenTelemetry Collector | Add an `otlp` exporter; see [examples/collector/otel-collector.yaml](../examples/collector/otel-collector.yaml) |
| Trace files | `ailogmon import <files>`; OTLP JSON (one export request per line, or one document per file) or OTLP protobuf (single message, or the Collector file exporter's length-prefixed form) |
| AWS Bedrock AgentCore | Spans carry `cloud.platform=aws_bedrock_agentcore`; AILogMon fills agent, endpoint, region and session from the resource attributes |

The API key picks the tenant. `X-AILogMon-Key: <key>` works in place of the `Authorization` header.

## What the spans need

AILogMon uses the OpenTelemetry GenAI semantic conventions:

- `gen_ai.operation.name`: `invoke_agent`, `execute_tool` or `chat` (also read from span names like `execute_tool get_weather`)
- `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.agent.version`
- `gen_ai.tool.name` on tool calls
- `gen_ai.conversation.id` or `session.id` for the session

Security context goes in `ailogmon.*` attributes, such as `ailogmon.principal.id`, `ailogmon.resource.uri`, `ailogmon.data.class` and `ailogmon.authz.decision`. See the schema spec. A span that lacks fields is still recorded; the event lists what is missing in `schema_issues`.

Frameworks that emit OpenInference attributes instead of GenAI ones (for example some LangChain and CrewAI instrumentations) need mapping that is not in this version.

## Import or forward files

```sh
# analyse locally and print findings
ailogmon import -profiles ./profiles -tenant acme traces.jsonl more.pb

# or send to a running server
AILOGMON_API_KEY=... ailogmon import -to http://ailogmon:4318 traces.jsonl
```

The extension picks the format: `.json`, `.jsonl` and `.ndjson` are JSON; `.pb`, `.proto` and `.bin` are protobuf. Files with other extensions are read as JSON if they start with `{`, otherwise as protobuf. JSON lines that hold metrics or logs instead of traces are skipped.
