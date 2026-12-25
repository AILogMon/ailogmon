# Checking evidence

AILogMon links every event into a hash chain. `ailogmon verify` checks the files it wrote. It needs only the files, and the public key if they are signed: no server and no network.

```sh
ailogmon import -profiles ./profiles -out evidence.jsonl -events traces.jsonl
ailogmon verify evidence.jsonl
```

Use `-events` with `serve` or `import`. Without it the file has no events, so there is nothing to check the anchors against.

For stronger evidence, sign the anchors and keep one log over all runs:

```sh
ailogmon keygen -out signing.pem          # also writes signing.pem.pub
ailogmon import -signing-key signing.pem -chain-state chain.json -profiles ./profiles -out evidence.jsonl -events traces.jsonl
ailogmon verify -public-key signing.pem.pub evidence.jsonl
```

See [deploy.md](deploy.md#signed-evidence) for how to keep the key and the state file.

## What is in the file

Each line is one JSON record.

| Record | Form | Hashed |
| --- | --- | --- |
| Event | `{"type":"event","event":{...}}` | Yes, linked to the event before it in the session |
| Session anchor | `{"type":"session_anchor","anchor":{...}}` | Yes, linked to the anchor before it of the same agent, and to the one before it in the log |
| Decision | `{"type":"decision","decision":{...}}`, in a file of its own, see [approvals.md](approvals.md) | Yes, linked to the decision before it |
| Finding | OCSF record, or `{"type":"finding",...}` | No. It names the hash of its event |

An anchor is written when a session closes. It holds the hash of the last event and the number of events. A late event opens a new segment of the session, with its own anchor.

Anchors also form one **log** across all agents. Each has the log's ID, a sequence number from 1, and the hash of the anchor before it, whichever agent that belongs to. With `-chain-state` all runs continue one log. Without it each start is a new log. Anchors of older versions have no log ID and are checked as before.

With `-signing-key` each anchor has a signature over its hash. The anchor's hash covers its last event, and that event covers the ones before it, so the signature protects every event that the anchor covers.

## Signatures

`-public-key FILE` requires that every anchor and every decision has a valid signature by this key. A record with no signature, a wrong one, or one by another key makes the result `TAMPERED`. Repeat the flag to give every key that was used, for example after a key change. Without the flag, signatures are not checked, and the report says so.

Get the public key from a source you trust, not from the place where the evidence file is. The key ID that `keygen` prints helps to compare.

Records from before you turned signing on are not signed, so with `-public-key` they are `TAMPERED`. Start a new output file and a new state file when you turn it on.

## Compare the log with a noted value

The report shows for each log its ID, its first and last sequence number, and its head, the hash of the last anchor. The newest anchors can be removed unseen. To find that, note these values from time to time in a place that the writer of the file cannot change. The last sequence number must never go down. If it is the same, the head must be the same too.

A log that does not begin at sequence number 1 is `TAMPERED`, because the anchors before it are missing.

## Check one agent or period

`-tenant`, `-agent`, `-from` and `-to` set a scope. Session anchors outside it need no events in the files, but their hashes, links and signatures are still checked. An event that is missing inside the scope is still `TAMPERED`, and events outside it are checked if they are there. The report says that a scope was used. If no anchor and no decision is in the scope, the result is `INCOMPLETE`. If only decisions are, the output says that there are no sessions.

An anchor is in the period if its `closed_at` is at `-from` or later and before `-to`. Both take a date, which means 0:00 UTC, or an RFC 3339 time.

You need this for the evidence in an [evidence pack](evidence-pack.md). `ailogmon verify -pack pack.zip` checks a whole pack.

## Results

| Result | Exit code | Meaning |
| --- | --- | --- |
| `VERIFIED` | 0 | Every event in the files matches its hash and has an anchor, and every decision matches its hash. See [what this check cannot show](#what-this-check-cannot-show) |
| `TAMPERED` | 1 | The records contradict each other: one was changed, removed, or added inside a chain, or with `-public-key` an anchor or decision has no valid signature. An unsigned decision after a signed one also counts, without the key too. A few faults look the same, see [Good to know](#good-to-know) |
| `UNREADABLE` | 2 | A line is not JSON or is too long. Also wrong usage, or a file that cannot be read |
| `INCOMPLETE` | 3 | Nothing contradicts, but not everything can be checked |

If more than one applies, the first in this order counts: `TAMPERED`, `UNREADABLE`, `INCOMPLETE`. The report names the file and line of each problem, and the tenant, agent and session where known. It lists up to 1,000 problems of each kind and counts the rest.

`INCOMPLETE` has these causes:

- Events have no anchor. AILogMon crashed, is still running, or the last anchor was removed.
- Anchors have no events, because the run had no `-events`. Anchors of a log say if their events were written, so removed events are `TAMPERED`. Older anchors do not say it: there, all events of the run may have been removed.
- The last line is cut short.
- An event is missing in a session, and no anchor follows it. A crash or a live file can cause this, because events are chained and written in separate steps: later events can be in the file before it. It can also mean that the event was removed. If an anchor covers the events after the gap, the result is `TAMPERED`.
- A finding names an event that is not in the files.
- A record or field is not known to this version. Use the version that wrote the file, or a newer one.
- A file has no events, anchors or decisions.

## Good to know

- **Give all files of a log together**, for example after log rotation: `ailogmon verify evidence.jsonl.1 evidence.jsonl`. With a part missing, the links into it are broken and the result is `TAMPERED`. Give each file once, or its lines count as duplicates.
- **Keep the lines as they were written.** The hash covers the bytes of each record. A tool that sorts keys, adds spaces or adds fields breaks it. The order of the lines does not matter.
- **Links.** A file name can be a symbolic link only to a file in the same directory or below it, by a relative path. Otherwise give the path of the file itself.
- **Starts.** An agent's chain begins once in each log, so without `-chain-state` once for each start of AILogMon that anchored a session of this agent. The report shows how many starts each agent has. Compare it with the restarts you know of. A run that crashed before its first anchor adds no start and no log. A session can also start again, after a restart or 24 hours after it closed.
- **Long lines.** Lines over 16 MiB are not read. `-max-line` sets another limit in MiB. If a line was skipped, the records around it can look as if one was removed. The report then says how many lines were too long.
- **Repeated anchors.** After a crash or a write error AILogMon can write its last anchors again, byte for byte. The check accepts that. The total of anchors counts every line, and the numbers of each agent count an anchor once.
- **Damaged lines.** If a crash cuts a line short, AILogMon starts a new line when it appends to the same `-out` file. The cut line stays, and the result is `UNREADABLE`. If you redirect stdout to a file instead, the first record of the new run is lost with the cut line, and this can look like tampering.
- **Shutdown.** `serve` waits up to 10 seconds for open HTTP requests, then anchors all sessions and stops. If a request had chained an event but not written it by then, that event is missing under an anchor. This looks like tampering.
- **Write errors.** If AILogMon cannot write its output, for example on a full disk, it logs an error, at most once a minute for events and findings. These records are lost, and it can look as if somebody removed them. Anchors are kept and written again later. Watch the free space and the log.
- **Changing `-events`.** In files of older versions: if a run with `-events` crashed, and a later run without it closed the same session, this can look like tampering.

## What this check cannot show

The report lists the limits that apply to the files and to the check you made.

Always:

- That the newest anchors of a log were removed together with their events. See [above](#compare-the-log-with-a-noted-value).
- That all records of a log were removed. Without `-chain-state` each start is a log of its own, so this can be a whole run.
- That events were removed that have no anchor yet, from the newest back.
- That findings were changed, added or removed. They are not chained or signed. The check only counts them and looks for their events.

For decision logs, see [approvals.md](approvals.md#what-this-does-not-prove).

With `-public-key`:

- That somebody who holds the signing key signed made-up records. AILogMon itself holds this key, so whoever controls its host can do that. Keep the key apart from the files.
- That records of another log, signed with the same key, were added. Use one key for each installation.
- That events with no anchor were changed or added. They are not signed yet. The result is then `INCOMPLETE`, not `VERIFIED`.

Without `-public-key`:

- That records were added. Whoever can append to the file can add a whole run, a session after the newest anchor, or more events to a session that is already anchored, with correct hashes. They do not need to rewrite anything.
- That somebody rewrote the whole file. Whoever can do that can change anything and recompute every hash.

For anchors of older versions, without a log ID:

- That a whole run was removed. Nothing links one run to the next.
- That all records of one agent were removed. Agents are not linked to each other.
- That an agent's newest sessions in a run were removed together with their anchors. They can be anywhere in the file, not only at the end.

Also send the records to storage that nobody can change afterwards, and limit who can write to the file.

## JSON report

`ailogmon verify -json FILE...` prints the report for other tools. The exit code is the same. Main fields:

| Field | Content |
| --- | --- |
| `result` | The result, as above |
| `files` | Name and record counts of each file |
| `events`, `anchors`, `findings`, `unmatched_findings` | Totals |
| `long_lines` | Number of lines that were too long to read |
| `agents` | For each agent: `starts`, `anchors`, `sessions`, `session_starts`, `events`, `anchored_events` |
| `logs` | For each log: `log_id`, `first_seq`, `last_seq`, `head` |
| `signed_anchors`, `signatures_checked` | Number of anchors with a signature, valid or not, and whether `-public-key` was given |
| `decisions`, `signed_decisions`, `decision_logs` | The same for decisions |
| `scope`, `out_of_scope` | Only with a scope: the scope, and the number of anchors outside it without events in the files |
| `pack` | Only with `-pack`: `manifest`, and `signature` (`valid`, `not valid`, `not checked` or `none`) |
| `issues` | `status`, `file`, `line`, `tenant_id`, `agent_id`, `session_id`, `message` |
| `issue_counts` | Number of problems of each kind |
| `limits` | What this check cannot show |

IDs longer than 256 bytes are cut in the report. If a file cannot be read, there is no report, only an error on stderr and exit code 2.
