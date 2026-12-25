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
| `VERIFIED` | 0 | Every event in the files matches its hash and has an anchor. See [what this check cannot show](#what-this-check-cannot-show) |
| `TAMPERED` | 1 | The records contradict each other: one was changed, removed, or added inside a chain. A few faults look the same, see [Good to know](#good-to-know) |
| `UNREADABLE` | 2 | A line is not JSON or is too long. Also wrong usage, or a file that cannot be read |
| `INCOMPLETE` | 3 | Nothing contradicts, but not everything can be checked |

If more than one applies, the first in this order counts: `TAMPERED`, `UNREADABLE`, `INCOMPLETE`. The report names the file and line of each problem, and the tenant, agent and session where known. It lists up to 1,000 problems of each kind and counts the rest.

`INCOMPLETE` has these causes:

- Events have no anchor. AILogMon crashed, is still running, or the last anchor was removed.
- Anchors have no events. The run had no `-events`, or all its events were removed.
- The last line is cut short.
- An event is missing in a session, and no anchor follows it. A crash or a live file can cause this, because events are chained and written in separate steps: later events can be in the file before it. It can also mean that the event was removed. If an anchor covers the events after the gap, the result is `TAMPERED`.
- A finding names an event that is not in the files.
- A record or field is not known to this version. Use the version that wrote the file, or a newer one.
- A file has no events or anchors.

## Good to know

- **Give all files of a log together**, for example after log rotation: `ailogmon verify evidence.jsonl.1 evidence.jsonl`. With a part missing, the links into it are broken and the result is `TAMPERED`. Give each file once, or its lines count as duplicates.
- **Keep the lines as they were written.** The hash covers the bytes of each record. A tool that sorts keys, adds spaces or adds fields breaks it. The order of the lines does not matter.
- **Links.** A file name can be a symbolic link only to a file in the same directory or below it, by a relative path. Otherwise give the path of the file itself.
- **Starts.** Each start of AILogMon begins a new chain for each agent. The report shows how many starts each agent has. Compare it with the restarts you know of. A session can also start again, after a restart or 24 hours after it closed.
- **Long lines.** Lines over 16 MiB are not read. `-max-line` sets another limit in MiB. If a line was skipped, the records around it can look as if one was removed. The report then says how many lines were too long.
- **Damaged lines.** If a crash cuts a line short and AILogMon then appends to the same file, the first record of the new run is lost too. This can look like tampering.
- **Shutdown.** `serve` waits up to 10 seconds for open HTTP requests, then anchors all sessions and stops. If a request had chained an event but not written it by then, that event is missing under an anchor. This looks like tampering.
- **Write errors.** AILogMon does not report errors when it writes its output, for example on a full disk. The records are lost, and it can look as if somebody removed them. Watch the free space.
- **Changing `-events`.** If a run with `-events` crashed, and a later run without it closed the same session, this can look like tampering. Use a new file when you change the flag.

## What this check cannot show

- That a whole run was removed. Nothing links one run to the next.
- That all records of one agent were removed. Agents are not linked to each other, so the chains of the others stay intact.
- That an agent's newest sessions in a run were removed together with their anchors. They can be anywhere in the file, not only at the end, because other agents may have written after them. The same is true for its newest events that have no anchor yet.
- That records were added after the end of a chain. Whoever can append to the file can add a whole run, or a session after an agent's newest anchor, with correct hashes. They do not need to rewrite anything.
- That somebody rewrote the whole file. Whoever can do that can change anything and recompute every hash.
- That findings were changed, added or removed. They are not chained. The check only counts them and looks for their events.

The hashes have no key, so anyone can compute them. Signed anchors are planned. Until then, send the records to storage that nobody can change afterwards, and limit who can write to the file.

## JSON report

`ailogmon verify -json FILE...` prints the report for other tools. The exit code is the same. Main fields:

| Field | Content |
| --- | --- |
| `result` | The result, as above |
| `files` | Name and record counts of each file |
| `events`, `anchors`, `findings`, `unmatched_findings` | Totals |
| `long_lines` | Number of lines that were too long to read |
| `agents` | For each agent: `starts`, `anchors`, `sessions`, `session_starts`, `events`, `anchored_events` |
| `issues` | `status`, `file`, `line`, `tenant_id`, `agent_id`, `session_id`, `message` |
| `issue_counts` | Number of problems of each kind |
| `limits` | What this check cannot show |

IDs longer than 256 bytes are cut in the report. If a file cannot be read, there is no report, only an error on stderr and exit code 2.
