# Checking evidence

AILogMon links every event into a hash chain. `ailogmon verify` checks the files it wrote. It needs only the files: no server, key or network.

```sh
ailogmon import -profiles ./profiles -out evidence.jsonl -events traces.jsonl
ailogmon verify evidence.jsonl
```

Use `-events` with `serve` or `import`. Without it the file has no events, so there is nothing to check the anchors against.

## What is in the file

Each line is one JSON record.

| Record | Form | Hashed |
| --- | --- | --- |
| Event | `{"type":"event","event":{...}}` | Yes, linked to the event before it in the session |
| Session anchor | `{"type":"session_anchor","anchor":{...}}` | Yes, linked to the anchor before it of the same agent |
| Finding | OCSF record, or `{"type":"finding",...}` | No. It names the hash of its event |

An anchor is written when a session closes. It holds the hash of the last event and the number of events. A late event opens a new segment of the session, with its own anchor.

## Results

| Result | Exit code | Meaning |
| --- | --- | --- |
| `VERIFIED` | 0 | Every event is unchanged and anchored |
| `TAMPERED` | 1 | A record was changed, added or removed |
| `UNREADABLE` | 2 | A line is not JSON or is too long. Also wrong usage, or a file that cannot be read |
| `INCOMPLETE` | 3 | Nothing contradicts, but not everything can be checked |

If more than one applies, the first in this order counts: `TAMPERED`, `UNREADABLE`, `INCOMPLETE`. The report names the file and line of each problem, and the tenant, agent and session where known. It lists up to 1,000 problems of each kind and counts the rest.

`INCOMPLETE` has these causes:

- Events have no anchor. AILogMon crashed, is still running, or the last anchor was removed.
- Anchors have no events. The run had no `-events`, or all its events were removed.
- The last line is cut short.
- An event just before the last one of an open session is missing. A crash can cause this, because events are chained and written in separate steps.
- A finding names an event that is not in the files.
- A record or field is not known to this version. Use the version that wrote the file, or a newer one.
- A file has no events or anchors.

## Good to know

- **Give all files of a log together**, for example after log rotation: `ailogmon verify evidence.jsonl.1 evidence.jsonl`. With a part missing, the links into it are broken and the result is `TAMPERED`. Give each file once, or its lines count as duplicates.
- **Keep the lines as they were written.** The hash covers the bytes of each record. A tool that sorts keys, adds spaces or adds fields breaks it. The order of the lines does not matter.
- **Starts.** Each start of AILogMon begins a new chain for each agent. The report shows how many starts each agent has. Compare it with the restarts you know of. A session can also start again, after a restart or 24 hours after it closed.
- **Long lines.** Lines over 16 MiB are not read. `-max-line` sets another limit in MiB. If a line was skipped, the records around it can look as if one was removed.
- **Damaged lines.** If a crash cuts a line short and AILogMon then appends to the same file, the first record of the new run is lost too. This can look like tampering.
- **Changing `-events`.** If a run with `-events` crashed, and a later run without it closed the same session, this can look like tampering. Use a new file when you change the flag.

## What this check cannot show

- That a whole run was removed. Nothing links one run to the next.
- That the newest records at the end were removed.
- That somebody rewrote the whole file. The hashes have no key, so whoever can rewrite everything can recompute them. Signed anchors are planned. Until then, send the file to storage that its writer cannot change.
- That findings were changed, added or removed. They are not chained. The check only counts them and looks for their events.

## JSON report

`ailogmon verify -json FILE...` prints the report for other tools. The exit code is the same. Main fields:

| Field | Content |
| --- | --- |
| `result` | The result, as above |
| `files` | Name and record counts of each file |
| `events`, `anchors`, `findings`, `unmatched_findings` | Totals |
| `agents` | For each agent: `starts`, `anchors`, `sessions`, `session_starts`, `events`, `anchored_events` |
| `issues` | `status`, `file`, `line`, `tenant_id`, `agent_id`, `session_id`, `message` |
| `issue_counts` | Number of problems of each kind |
| `limits` | What this check cannot show |

IDs longer than 256 bytes are cut in the report. If a file cannot be read, there is no report, only an error on stderr and exit code 2.
