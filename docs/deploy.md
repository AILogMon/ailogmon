# Deploying AILogMon

AILogMon is one binary, `ailogmon`, also shipped as a container image (`ghcr.io/ailogmon/ailogmon`). It runs in your own environment: traces, findings and baselines stay there.

> Licence: production use needs a commercial licence. Evaluation, development and testing are free. See [COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md).

## What you need

- Declared profiles: one JSON file per agent version, in one directory. See `examples/profiles/`.
- An API key that agents or the Collector present. Generate one with `openssl rand -hex 32`.
- A place for state: the baseline file, its key file (`<baseline-file>.key`), the decision log (`<baseline-file>.decisions.jsonl`) and, if you use them, the CloudWatch checkpoint and the chain state. In the image this is `/var/lib/ailogmon`.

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

## Signed evidence

By default the evidence hashes have no key, and each start begins a new log. Two flags of `serve` and `import` change that:

| Flag | Effect |
| --- | --- |
| `-signing-key FILE` | Signs every session anchor and every decision with this private key |
| `-chain-state FILE` | Continues one evidence log over all runs, so a removed run leaves a gap |

```sh
ailogmon keygen -out signing.pem     # run once; writes signing.pem and signing.pem.pub
ailogmon serve -signing-key /etc/ailogmon/signing.pem -chain-state /var/lib/ailogmon/chain.json \
  -out /var/lib/ailogmon/evidence.jsonl -events ...
```

Start with a new output file and a new state file when you turn signing on. [evidence.md](evidence.md) explains how to check the files.

**The key**

- `keygen` never replaces a file. Back up the private key as a secret, or make a new one if it is lost: old files need only the old public key.
- The file must belong to the user that runs AILogMon (65532 in the image). If other users can read it, AILogMon removes their access. If it cannot, for example on a read-only mount, it does not start. So mount a secret with mode 0400 and the right owner.
- Do not store the private key with the evidence. Whoever has both can make up records. Give the public key to those who check, over another channel.
- Use one key for each installation.
- To change the key, stop AILogMon and start it with the new one. The log continues. Keep the old public key: `verify` needs `-public-key` for each key that was used.

**The state file**

- It holds the place in the log, the last hash of each agent, and anchors that may not be in the output yet. It holds no key and no events, but it holds tenant, agent and session IDs. Its mode is 0600.
- Only one running process can use it. A second one with the same file stops with an error. The lock is on `<file>.lock`, which stays in place. File locks may not work on some network file systems.
- If the file is damaged, AILogMon does not start. Do not go back to an older copy while you keep newer output: the log would fork, and that looks like tampering. Move the state file away and start a new log instead, and note why. The old log stays valid.
- For this reason, a backup of the state file is useful only together with the output of the same moment. If the state is lost, nothing in the evidence is lost: the next start begins a new log.
- The directory of the state file must exist. AILogMon does not create it, so a mistyped directory cannot start a new log.
- Use `-out` with a file. AILogMon then makes sure that the records are on disk before it forgets them. With stdout it only knows that they were handed over.

## TLS

Put AILogMon behind a TLS-terminating load balancer, or give it a certificate:

```sh
ailogmon serve -tls-cert /etc/ailogmon/tls/cert.pem -tls-key /etc/ailogmon/tls/key.pem ...
```

Both listeners then use TLS 1.2 or later, and TLS 1.2 allows only ECDHE key exchange with AES-GCM or ChaCha20-Poly1305. Use `-tls-min-version 1.3` to require TLS 1.3. See [crypto.md](crypto.md) for every algorithm AILogMon uses and how to change them. The API key travels in a header, so use TLS whenever traffic leaves the host. For the health check with TLS: `ailogmon health -url https://127.0.0.1:4318/healthz -ca /etc/ailogmon/tls/ca.pem`.

## Read-only API

`ailogmon api` answers queries about the files that `serve` writes ([api.md](api.md)). Run it as a second process or container, so that queries cannot slow down detection. `serve` needs `-out FILE -events` for this.

```sh
docker run -d --name ailogmon-api --no-healthcheck \
  -e AILOGMON_READ_KEY=$(cat ailogmon-read.key) \
  -v ailogmon-data:/var/lib/ailogmon:ro -v $PWD/tls:/etc/ailogmon/tls:ro \
  -p 127.0.0.1:4320:4320 \
  ghcr.io/ailogmon/ailogmon:TAG api -listen 0.0.0.0:4320 -tenant default \
    -evidence /var/lib/ailogmon/evidence.jsonl \
    -decision-log /var/lib/ailogmon/baseline.json.decisions.jsonl \
    -tls-cert /etc/ailogmon/tls/cert.pem -tls-key /etc/ailogmon/tls/key.pem
```

- Use an image that has the `api` command: 0.1.0 does not.
- Make a key of its own with `openssl rand -hex 32`. Do not give this container the ingest key, the signing key or a writable volume.
- The files must exist before it starts, and the user of the container (65532) must be able to read them. The volume above also holds the baseline and its key. If you can, keep the evidence in a volume of its own.
- The health check of the image is for `serve`, so the example turns it off. To check the API use `ailogmon health -url https://127.0.0.1:4320/healthz -ca FILE`.
- Memory: see [Limits](api.md#limits).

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
- **Sessions**: a session with no events for 15 minutes (`-session-idle`) is closed and anchored in its agent's chain and in the log. On shutdown every open session is anchored. If the output cannot be written, AILogMon logs it and tries the anchors again every minute; lost events and findings are not written again. A late event within 24 hours continues the session's chain in a new segment, anchored on its own. Events resent by an exporter are recognised by event ID and recorded once. Events without a session ID are chained per trace.
- **Profiles** are read at start; restart to load new ones.
- **Baseline approvals**: stop the server, then use `ailogmon baseline list|approve` as the same user as the server (see [baseline.md](baseline.md)). `approve` needs `-by` and `-reason`, and `-signing-key` if the server has one.
- **Approval history**: `ailogmon decisions` prints who approved what, and since when each profile is in use ([approvals.md](approvals.md)). Back up the decision log. AILogMon starts without a usable one, but then logs an error and does not record the profiles.
- **One tenant per process** in this version: the API key maps to `-tenant`.

## Limits of v0.1.0

- Detect only. There is no inline blocking and no automated response yet.
- State lives in local files, not a database; run one replica.
- Open sessions are kept in memory. After a crash their events have no anchor. Evidence is not yet written to WORM storage.
