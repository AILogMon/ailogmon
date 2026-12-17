# ailogmon
AILogMon: security logging and misbehavior monitoring for AI agents

## Licence

AILogMon is **source-available** under the [Business Source License 1.1](LICENSE).

- **Free:** reading, modifying and redistributing the code, and any **non-production** use such as evaluation, development, testing and research.
- **Paid:** any **production** use, including running AILogMon as a hosted or managed service for others, needs a commercial licence. See [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Open source later:** each version becomes available under the Apache License 2.0 four years after its first public release.

Contributions are accepted under the [CLA](CLA.md). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

The first slice ingests OpenTelemetry traces from AWS Bedrock AgentCore (and any agent that emits OTel GenAI spans), chains every event into a per-session hash chain, and checks each action against the agent version's declared profile.

### Try it in two minutes

Needs Go 1.24 or later.

```sh
go run ./cmd/ailogmon-demo        # replays the 36 evaluation scenarios and prints what was caught
go run ./cmd/ailogmon-demo -v     # also prints every finding with its evidence hash
```

To watch live traffic instead, start the receiver and send it a short agent session from the real OpenTelemetry Python SDK:

```sh
go run ./cmd/ailogmon-dev -key devkey -profiles examples/profiles
# in a second terminal
pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-http
python examples/send_agent_trace.py
```

### Tests

```sh
go test ./...
```

To connect a real agent, point its's OTLP/HTTP trace exporter at `http://127.0.0.1:4318` with the header `Authorization: Bearer devkey` and `http/protobuf` as the protocol. Findings and session anchors print to stdout as JSON lines. Use `-grace 336h` to give a tenant a 14-day grace period in which undeclared tools are reported as anomalies instead of violations; the default is deny.

| Package | Role |
| --- | --- |
| `internal/receiver` | OTLP/HTTP trace receiver; the API key sets the tenant |
| `internal/mapping` | OTLP spans to normalized events; AgentCore resource-attribute enrichment |
| `internal/profile` | Declared profiles (one per agent version, immutable) |
| `internal/evidence` | Per-session hash chain; each closed session is anchored in a per-agent chain |
| `internal/detect` | Observed-vs-declared rules and first-seen tools |
| `internal/pipeline` | Wires the steps together in one process |
