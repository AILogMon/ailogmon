# Getting agent traces into AILogMon

AILogMon reads OpenTelemetry traces. Anything that can produce OTLP trace data can feed it.

| Source | How |
| --- | --- |
| Agent or SDK exporting OTLP/gRPC | Point the exporter at `ailogmon:4317` with metadata `authorization: Bearer <key>` |
| Agent or SDK exporting OTLP/HTTP | `http://ailogmon:4318/v1/traces`, `application/x-protobuf` or `application/json`, gzip allowed, header `Authorization: Bearer <key>` |
| OpenTelemetry Collector | Add an `otlp` exporter; see [examples/collector/otel-collector.yaml](../examples/collector/otel-collector.yaml) |
| Trace files | `ailogmon import <files>`; OTLP JSON (one export request per line, or one document per file) or OTLP protobuf (single message, or the Collector file exporter's length-prefixed form) |
| AWS Bedrock AgentCore, pulled from CloudWatch | `ailogmon serve -cloudwatch-log-group aws/spans`; see below |
| AWS Bedrock AgentCore, pushed | Spans carry `cloud.platform=aws_bedrock_agentcore`; AILogMon fills agent, endpoint, region and session from the resource attributes |

The API key picks the tenant. `X-AILogMon-Key: <key>` works in place of the `Authorization` header.

## What the spans need

AILogMon uses the OpenTelemetry GenAI semantic conventions:

- `gen_ai.operation.name`: `invoke_agent`, `execute_tool` or `chat` (also read from span names like `execute_tool get_weather`)
- `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.agent.version`
- `gen_ai.tool.name` on tool calls
- `gen_ai.conversation.id` or `session.id` for the session

Security context goes in `ailogmon.*` attributes, such as `ailogmon.principal.id`, `ailogmon.resource.uri`, `ailogmon.data.class` and `ailogmon.authz.decision`. See the schema spec. On AgentCore, `cloud.resource_id` is kept as the platform identity. If it differs from a self-declared `gen_ai.agent.id`, AILogMon raises `agent_identity_mismatch`, unless the profile lists the platform identity under `agent.platform_ids`. A span that lacks fields is still recorded; the event lists what is missing in `schema_issues`.

Frameworks that emit OpenInference attributes instead of GenAI ones (for example some LangChain and CrewAI instrumentations) need mapping that is not in this version.

### Redaction of resource URIs

`ailogmon.resource.uri` can hold personal data and secrets. AILogMon redacts it before it stores the event or prints a finding:

- the user part of email addresses; the domain stays, because it shows where data goes: `mailto:[USER]@acme.sg`
- the user name, password or token before the host: `https://[USER]@api.example/`
- the values of credential parameters in the query and fragment, such as `token`, `sig`, `password`, `code` and `X-Amz-Signature`
- the secret of a Slack webhook
- the card numbers, phone numbers, NRICs, keys and tokens that are also redacted in other text
- any run of 8 or more digits, as `[NUMBER]` or `[CARD]`, also in a host or path: a cloud account ID such as the one in `https://<account>.dkr.ecr.<region>.amazonaws.com/` is replaced

A `mailto` URI is rebuilt instead, because only its recipients matter as evidence. Every recipient in the address part, `to`, `cc` and `bcc` keeps its host and nothing else. Any other header, such as the subject or body, keeps its name, and its value becomes `[TEXT]`: `mailto:[USER]@acme.sg?cc=[USER]@partner.example&subject=[TEXT]`. The result is not percent-encoded.

Percent-encoded values are found up to three layers deep. A URI without any of these is stored exactly as it arrived, unless it is longer than 8 KiB. Then it is cut after a separator such as `/`, `&` or `,` and ends with `[TRUNCATED]`, so recipients or parameters after that are not in the evidence. The placeholders can make a stored `mailto` URI longer than 8 KiB, up to four times.

Detection does not get weaker: the egress rules and the [baseline](baseline.md#redacted-values) use the original URI, which is only in memory while the event is handled. The evidence hash covers the redacted event, so a stored event can be verified, but the original URI cannot be recovered from it or proven by it.

Redaction is pattern based. It can miss a name in a path, a secret under an unusual parameter name or in a path, and data in another encoding, such as Base64 or `+` for a space. In a `mailto` URI, a recipient without an `@` is kept if it looks like a domain, as in `mailto:acme.sg`, so `mailto:first.last` is kept too. Redaction can also remove something harmless, such as `page_token`. If the port of a URL is not a number, the text after the host may be a password with an unescaped `/`, so everything up to the next `@` is removed, and the host with it: `https://evil.com:80x/collect?to=a@good.sg` is shown as `https://[USER]@good.sg`. The egress decision is still about the original. Do not put secrets in URIs that you send.

## Pull AgentCore spans from CloudWatch Logs

With CloudWatch Transaction Search on, AgentCore Runtime writes every span as a log event in CloudWatch Logs. AILogMon can read them there, so nothing changes in the agent. Where the spans go depends on the agent ([AWS docs](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-configure.html#observability-configure-unified-traces)):

- **Agents created since their Region gained the unified span destination (July 2026)** write spans to the `spans` stream of their own log group, `/aws/bedrock-agentcore/runtimes/<agent_id>-<endpoint_name>`, next to their structured logs. This is the default for new agents. It needs ADOT 0.18.0 or later in the agent.
- **Older agents**, agents with `UNIFIED_TRACES_DESTINATION_ENABLED=false`, and AgentCore gateways, memory and built-in tools write to the shared `aws/spans` log group.

Name every log group to read. Repeat the flag, or separate groups with commas:

```sh
AWS_REGION=ap-southeast-1 ailogmon serve -profiles ./profiles -tenant acme \
  -cloudwatch-log-group /aws/bedrock-agentcore/runtimes/claims_triage-AbCdEf1234-DEFAULT \
  -cloudwatch-log-group aws/spans \
  -cloudwatch-checkpoint /var/lib/ailogmon/cw.json
```

- Credentials come from the usual AWS SDK chain (environment, profile, SSO, instance or task role). The Region must be set (`-cloudwatch-region` or `AWS_REGION`).
- The role only needs `logs:FilterLogEvents` on each log group, for example `arn:aws:logs:ap-southeast-1:111122223333:log-group:/aws/bedrock-agentcore/runtimes/*:*` and `arn:aws:logs:ap-southeast-1:111122223333:log-group:aws/spans:*`.
- An agent's own log group also holds its structured logs and standard output. Only records with a span start time are read as spans; the rest are counted as "not spans" and skipped.
- Only agent spans are kept: AgentCore resources (`cloud.platform=aws_bedrock_agentcore`, or an `aws.log.group.names` under `/aws/bedrock-agentcore/`), `gen_ai.*` or `ailogmon.*` attributes on the span or its resource, and GenAI operation span names such as `execute_tool …` and `invoke_agent …`. `aws/spans` also holds spans from every other X-Ray traced service; `-cloudwatch-all` keeps them too.
- It polls every 30 s (`-cloudwatch-interval`). Each poll re-reads the last 10 minutes (`-cloudwatch-lag`) and skips events it has seen, to catch events CloudWatch makes readable late. We have not yet confirmed on a real agent whether a span's log event carries its start or end time; until then keep the lag above your longest agent span. An event that arrives later than the lag is missed.
- Spans are handed to the pipeline in batches of 500, and each batch is recorded in the checkpoint as soon as it is processed, so a large backlog is not held in memory and is not replayed after a failure.
- The read position is saved in the checkpoint file, with the log group and Region, so a restart resumes without replaying and a checkpoint is never reused for another group or Region. With several log groups, each gets its own file next to the one named (for example `cw-aws_spans.json`). With no checkpoint the first poll starts 15 minutes back (`-cloudwatch-lookback`).
- `serve` stops with an error if a log group does not exist, access is denied or a checkpoint cannot be read, instead of retrying for ever. Throttling and network errors are retried.
- `-http "" -grpc ""` runs the CloudWatch pull alone, with no listening ports and no API key.

Files exported from CloudWatch work with `ailogmon import` too: one span record per line, or the JSON that `aws logs filter-log-events` prints. Log records in the same export are skipped. Large files are sent in batches of 1,000 spans.

## Import or forward files

```sh
# analyse locally and print findings
ailogmon import -profiles ./profiles -tenant acme traces.jsonl more.pb

# or send to a running server
AILOGMON_API_KEY=... ailogmon import -to http://ailogmon:4318 traces.jsonl
```

The extension picks the format: `.json`, `.jsonl` and `.ndjson` are JSON; `.pb`, `.proto` and `.bin` are protobuf. Files with other extensions are read as JSON if they start with `{`, otherwise as protobuf. JSON lines that hold metrics or logs instead of traces are skipped.
