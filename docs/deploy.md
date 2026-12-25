# Deploying AILogMon

AILogMon is one binary, `ailogmon`, also shipped as a container image (`ghcr.io/ailogmon/ailogmon`). It runs in your own environment: traces, findings and baselines stay there.

> Licence: production use needs a commercial licence. Evaluation, development and testing are free. See [COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md).

## What you need

- Declared profiles: one JSON file per agent version, in one directory. See `examples/profiles/`.
- An API key that agents or the Collector present. Generate one with `openssl rand -hex 32`.
- A place for state: the baseline file, its key file (`<baseline-file>.key`) and, if you use it, the CloudWatch checkpoint. In the image this is `/var/lib/ailogmon`.

## Run the container

```sh
docker run -d --name ailogmon \
  -e AILOGMON_API_KEY=$(cat ailogmon.key) \
  -v $PWD/profiles:/etc/ailogmon/profiles:ro \
  -v ailogmon-data:/var/lib/ailogmon \
  -p 127.0.0.1:4317:4317 -p 127.0.0.1:4318:4318 \
  ghcr.io/ailogmon/ailogmon:0.1.0
```

The default command serves OTLP/gRPC on 4317 and OTLP/HTTP on 4318, reads profiles from `/etc/ailogmon/profiles`, and keeps the learned baseline in `/var/lib/ailogmon/baseline.json`. Pass your own `serve ...` arguments to change anything (`docker run ... ghcr.io/ailogmon/ailogmon:0.1.0 serve -h` lists them).

The image is distroless, runs as a non-root user (65532), and has a health check (`ailogmon health`).

## Compose: AILogMon behind an OpenTelemetry Collector

[deploy/compose](../deploy/compose) runs AILogMon with a Collector in front of it. Agents send to the Collector; only the Collector talks to AILogMon.

```sh
cd deploy/compose
cp .env.example .env        # set AILOGMON_API_KEY and AILOGMON_PROFILES
docker compose up -d
docker compose logs -f ailogmon
```

## Findings

Findings, and session anchors from the evidence chain, are written as JSON lines to stdout, or to a file with `-out`. By default findings are OCSF 1.3 Detection Finding records (class 2004), which most SIEMs ingest directly: ship the container log or the file with your usual agent (Fluent Bit, CloudWatch agent, Splunk forwarder). `-format native` writes AILogMon's own shape instead. `-events` also writes every normalized event, which `ailogmon verify` needs to check the evidence ([evidence.md](evidence.md)); `-no-info` drops informational findings.

## TLS

Put AILogMon behind a TLS-terminating load balancer, or give it a certificate:

```sh
ailogmon serve -tls-cert /etc/ailogmon/tls/cert.pem -tls-key /etc/ailogmon/tls/key.pem ...
```

Both listeners then use TLS 1.2 or later, and TLS 1.2 allows only ECDHE key exchange with AES-GCM or ChaCha20-Poly1305. Use `-tls-min-version 1.3` to require TLS 1.3. See [crypto.md](crypto.md) for every algorithm AILogMon uses and how to change them. The API key travels in a header, so use TLS whenever traffic leaves the host. For the health check with TLS: `ailogmon health -url https://127.0.0.1:4318/healthz -ca /etc/ailogmon/tls/ca.pem`.

## AWS Bedrock AgentCore with CloudWatch

To read AgentCore spans from CloudWatch instead of receiving them, add the CloudWatch flags (see [ingest.md](ingest.md)):

```sh
docker run -d --name ailogmon \
  -e AWS_REGION=ap-southeast-1 \
  -v $PWD/profiles:/etc/ailogmon/profiles:ro -v ailogmon-data:/var/lib/ailogmon \
  ghcr.io/ailogmon/ailogmon:0.1.0 serve -http "" -grpc "" \
    -profiles /etc/ailogmon/profiles -tenant acme \
    -baseline-file /var/lib/ailogmon/baseline.json \
    -cloudwatch-log-group /aws/bedrock-agentcore/runtimes/claims_triage-AbCdEf1234-DEFAULT \
    -cloudwatch-log-group aws/spans \
    -cloudwatch-checkpoint /var/lib/ailogmon/cloudwatch-checkpoint.json
```

New AgentCore agents write spans to their own log group; older agents, gateways, memory and built-in tools use `aws/spans`. Name each group you want read (see [ingest.md](ingest.md)). On ECS or EKS, give the task an IAM role with only `logs:FilterLogEvents` on those log groups. Do not pass long-lived access keys. Run it in the same Region as the agents (for Singapore, `ap-southeast-1`), so trace data does not leave the Region.

## Operations

- **State**: back up `/var/lib/ailogmon`. Losing the baseline file restarts learning. Losing its key file, `baseline.json.key`, makes arguments and destinations that were redacted alert once more (see [baseline.md](baseline.md#redacted-values)). Keep the key file private (mode 0600) and back it up separately from the baseline file if you can: together they allow guessing of redacted values. The state directory must support hard links, which are used to create the key file safely. Losing a CloudWatch checkpoint replays `-cloudwatch-lookback`. With several log groups there is one checkpoint file per group.
- **Sessions**: a session with no events for 15 minutes (`-session-idle`) is closed and anchored in its agent's chain. On shutdown every open session is anchored. A late event within 24 hours continues the session's chain in a new segment, anchored on its own. Events resent by an exporter are recognised by event ID and recorded once. Events without a session ID are chained per trace.
- **Profiles** are read at start; restart to load new ones.
- **Baseline approvals**: stop the server, then use `ailogmon baseline list|approve` as the same user as the server (see [baseline.md](baseline.md)).
- **One tenant per process** in this version: the API key maps to `-tenant`.

## Limits of v0.1.0

- Detect only. There is no inline blocking and no automated response yet.
- State lives in local files, not a database; run one replica.
- Evidence chains are kept in memory and anchored to the output; they are not yet written to WORM storage.
