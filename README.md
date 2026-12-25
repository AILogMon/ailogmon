# ailogmon
AILogMon: security logging and misbehavior monitoring for AI agents

## Licence

AILogMon is **source-available** under the [Business Source License 1.1](LICENSE).

- **Free:** reading, modifying and redistributing the code, and any **non-production** use such as evaluation, development, testing and research.
- **Paid:** any **production** use, including running AILogMon as a hosted or managed service for others, needs a commercial licence. See [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Open source later:** each version becomes available under the Apache License 2.0 four years after its first public release.

Contributions are accepted under the [CLA](CLA.md). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Run it

```sh
docker run -d -e AILOGMON_API_KEY=... -v $PWD/profiles:/etc/ailogmon/profiles:ro \
  -p 127.0.0.1:4317:4317 -p 127.0.0.1:4318:4318 ghcr.io/ailogmon/ailogmon:0.1.0
```

See [docs/deploy.md](docs/deploy.md) for compose with an OpenTelemetry Collector, TLS and AWS AgentCore via CloudWatch, and [docs/ingest.md](docs/ingest.md) for every trace source.

## Development

AILogMon ingests OpenTelemetry traces from any OTLP source: agents and SDKs over gRPC or HTTP (protobuf or JSON), an OpenTelemetry Collector, or trace files. AWS Bedrock AgentCore spans get extra enrichment. It chains every event into a per-session hash chain, and checks each action against the agent version's declared profile.

### Try it in two minutes

Needs Go 1.24 or later.

```sh
go run ./cmd/ailogmon-demo        # replays the 36 evaluation scenarios and prints what was caught
go run ./cmd/ailogmon-demo -v     # also prints every finding with its evidence hash
```

To watch live traffic instead, start the server and send it a short agent session from the real OpenTelemetry Python SDK:

```sh
AILOGMON_API_KEY=devkey go run ./cmd/ailogmon serve -profiles examples/profiles -tenant dev
# in a second terminal
pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-http
python examples/send_agent_trace.py
```

### Detection coverage today

Replaying the 36 scenarios catches **7 of 26 attacks with the intended detector and 8 more with another rule; 11 are missed**, including M10-A (spoofed orchestrator message, critical). All 10 benign look-alikes stay quiet. The misses need detectors that are not built yet: the LLM judge for goal drift and deception, multi-agent and loop analysis, and content inspection. `internal/scenario/scenario_test.go` pins every verdict, so a change in coverage shows up as a test failure.

### Check the evidence

```sh
go run ./cmd/ailogmon import -profiles examples/profiles -out evidence.jsonl -events FILE...
go run ./cmd/ailogmon verify evidence.jsonl
```

`verify` works offline and reports records that contradict the hash chain. Add `-signing-key` (from `ailogmon keygen`) and `-chain-state` to sign the evidence and link all runs, and check it with `verify -public-key`. Some removed or added records cannot be found even then. [docs/evidence.md](docs/evidence.md) explains the results and what the check cannot show.

### Who approved it

Each `ailogmon baseline approve` needs `-by` and `-reason`, and is recorded in a hash-linked decision log together with the declared profiles in use. `ailogmon decisions` prints it. See [docs/approvals.md](docs/approvals.md), also for what it does not prove.

### Give an auditor the evidence of one agent

```sh
ailogmon pack -agent AGENT -from 2026-10-01 -to 2027-01-01 -out pack.zip evidence.jsonl
ailogmon verify -pack pack.zip
```

The zip file has a report to read and the original records, so that somebody else can check them again. It also shows the IDs of the other agents in the log. See [docs/evidence-pack.md](docs/evidence-pack.md).

### Query it

`ailogmon api` lets your own tools and agents ask for findings, events, approvals and the evidence check over HTTP. It is read-only, has its own key, and runs apart from `serve`. See [docs/api.md](docs/api.md).

### Tests

```sh
go test ./...
```

To connect a real agent, point its OTLP trace exporter at `127.0.0.1:4317` (gRPC) or `http://127.0.0.1:4318` (HTTP) with the header `Authorization: Bearer devkey`. To analyse saved trace files instead, run `go run ./cmd/ailogmon import -profiles examples/profiles FILE...`. Findings (OCSF Detection Finding by default, `-format native` for AILogMon's own form) and session anchors print to stdout as JSON lines. See [docs/ingest.md](docs/ingest.md) for every source, including an OpenTelemetry Collector config and pulling AgentCore spans from CloudWatch Logs (`-cloudwatch-log-group /aws/bedrock-agentcore/runtimes/<agent_id>-<endpoint>` for new agents, `aws/spans` for older ones). Use `-grace 336h` to give a tenant a 14-day grace period in which undeclared tools are reported as anomalies instead of violations; the default is deny.

| Package | Role |
| --- | --- |
| `cmd/ailogmon` | The `serve`, `import`, `verify`, `pack`, `keygen`, `baseline`, `decisions`, `api` and `health` commands |
| `internal/receiver` | OTLP/gRPC and OTLP/HTTP (protobuf and JSON) trace receiver; the API key sets the tenant |
| `internal/otlpfile` | Reads OTLP JSON and protobuf trace files, and AgentCore span records exported from CloudWatch Logs |
| `internal/connector/cwlogs` | Pulls AgentCore spans from CloudWatch Logs |
| `internal/mapping` | OTLP spans to normalized events; AgentCore resource-attribute enrichment |
| `internal/profile` | Declared profiles (one per agent version, immutable) |
| `internal/evidence` | Per-session hash chain; each closed session is anchored in a per-agent chain and in one log over all agents and runs, signed if you give a key; the decision log; checks evidence files ([docs/evidence.md](docs/evidence.md)) |
| `internal/pack` | Makes and checks evidence packs ([docs/evidence-pack.md](docs/evidence-pack.md)) |
| `internal/detect` | Observed-vs-declared rules and first-seen tools |
| `internal/baseline` | Learned per-agent baseline: new tools, actions, destinations, sequences and rate spikes ([docs/baseline.md](docs/baseline.md)) |
| `internal/pipeline` | Wires the steps together in one process |
| `internal/ocsf` | Findings as OCSF Detection Finding records |
| `internal/readapi` | The read-only query API over evidence files and the decision log ([docs/api.md](docs/api.md)) |
| `internal/redact` | Removes secrets and personal data from stored text |
| `internal/cryptosuite` | Every crypto choice in one place: approved digests, `-digest`, verification by label, TLS policy, Ed25519 signing ([docs/crypto.md](docs/crypto.md)) |
| `internal/output` | Writes events, findings and anchors as JSON lines |
