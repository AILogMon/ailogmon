# Evidence pack

`ailogmon pack` puts the evidence of one agent and one period in a zip file. An auditor can read the report in it, and check the records again without you.

```sh
ailogmon pack -agent AGENT -tenant acme -from 2026-10-01 -to 2027-01-01 \
  -profiles ./profiles -decision-log baseline.json.decisions.jsonl \
  -public-key signing.pem.pub -signing-key pack.pem -out pack.zip evidence.jsonl
ailogmon verify -pack pack.zip -public-key signing.pem.pub -public-key pack.pem.pub
```

Give all evidence files of a log together. `-tenant` is `default` if you leave it out. `-from` is inclusive and `-to` is exclusive: a date means 0:00 UTC, and RFC 3339 times work too. A session belongs to the period in which its anchor was written (`closed_at`).

`pack` first checks the source files as `ailogmon verify` does, and has the same [exit codes](evidence.md#results). It writes the pack also if the result is not `VERIFIED`, and the report shows the result first. If it cannot write a pack, for example because the agent has no records in the period or the output file exists, it prints an error and the exit code is 2.

The pack gets its name only when it is complete. Until then it is a file `ailogmon-pack-*.tmp` in the same directory, which `pack` removes if it fails or is stopped with SIGINT (Ctrl-C), SIGTERM or SIGHUP. After SIGKILL, SIGQUIT or a power failure this file can stay. It holds evidence, so delete it. The directory must be on a file system with hard links.

## What is in it

| File | Content |
| --- | --- |
| `report.html` | The result and what it does not prove, profiles, activity, findings, approvals, and how to check the pack |
| `evidence.jsonl` | The original lines: events and findings of the agent and period, and **the session anchors of all agents** |
| `decisions.jsonl` | With `-decision-log`: **the whole decision log** |
| `profiles/` | With `-profiles`: the profile files of the agent |
| `manifest.json` | Tool version, scope, result, and the SHA-256 digests of the source files and the files in the pack |
| `manifest.sig` | With `-signing-key`: the signature of the manifest |

**The pack shows some data of other agents.** Without all anchors the log chain would be broken. They show the tenant, agent and session IDs of the other agents, the number of events in each session, and when it closed. The decision log shows who approved what for the other agents and why, with the names of the approved tools and actions. Leave `-decision-log` out if the reader must not see that. Events, findings and arguments of other agents are never in `evidence.jsonl`.

## What is left out

- **Sessions without an anchor**, for example those still open. The report counts them, if their events were received in the period.
- Lines that hold more than one record or repeat a JSON key, because nobody can say whose data that is. The check reports them as `TAMPERED`.
- Anchors that AILogMon wrote twice are in the pack once.

A finding whose event is not in the source files is placed by its own time, and the report counts these. A finding that names the agent, but whose event is of another agent or on a line that is left out, is not in the pack. The report counts these too.

If the agent has decisions in the period but no session closed, the pack holds only the approvals. The report and `verify` say so.

The source files are checked as a whole, so an open session of any agent makes the result `INCOMPLETE`. To avoid that, pack a file that is no longer in use.

## Check a pack

`ailogmon verify -pack pack.zip` checks that no file was changed, added or removed, and then the records. It unpacks nothing to disk. If the source files were not `VERIFIED` when the pack was made, the result is not `VERIFIED` either. Do not repack the zip file: only the exact layout that `pack` writes is accepted, so no data can be hidden before, between or after the files. Any other zip file is `TAMPERED`.

One place is left: `verify` checks what the compressed data of a file unpacks to, not how it was compressed. The same content can be compressed in more than one way, and compressed data has some unused bits. Somebody can hide data there without a change to the content of any file.

The report also has the commands to check the unpacked files. They use the [scope](evidence.md#check-one-agent-or-period) of the pack.

- **Without `-signing-key`** a change is found only until somebody computes the manifest again. Whoever can write to the pack can do that, and can also change the report.
- With `-public-key`, a pack that is not signed is `INCOMPLETE`, even if its anchors are signed: the key does not protect the report. Check such a pack without the key, and its unpacked records with it.
- Without `-public-key`, signatures are not checked, and the output says so.
- Give the keys of the records as well as the key of the pack. If you give only the key of the pack, and its signed manifest says that the records are not signed, only the signature of the pack is checked, and the output has a warning. With any other key, records without a signature are `TAMPERED`.
- Each key you give counts for the pack and for the records. If the pack has a key of its own, unpack the pack and also check the records with only their own key: then the holder of the pack key cannot have signed changed records.

A pack can be 4 GiB unpacked, not more than about 100 times as large as the zip file, and have 2,000,000 lines in `evidence.jsonl` and `decisions.jsonl` together. `pack` and `verify -pack` refuse more. For less, choose a shorter period, but the anchors and decisions of all agents always count. The check keeps the hashes and IDs of each record, and the whole text of decisions, in memory: a pack from somebody you do not trust can use some GiB.

## What it does not prove

The [limits of `verify`](evidence.md#what-this-check-cannot-show) apply. Also:

- Whoever made the pack chose the source files, and could leave some out.
- `verify -pack` compares the report with its digest. It does not make the report again from the records.
- A finding is not hashed, so it counts for the agent that it names.
- The pack does not say that a law, standard or policy is met.
