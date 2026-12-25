# Approval history

Who allowed this agent to delete records? The **decision log** answers that. AILogMon adds a record to it when:

| Action | Written by | When |
| --- | --- | --- |
| `baseline_approve` | `ailogmon baseline approve` | Somebody approves pending behaviour |
| `profile_in_use` | `serve` and `import` | A declared profile is loaded, and its content is not the one last recorded for that agent version |

```sh
ailogmon baseline approve -baseline-file baseline.json -tenant acme -agent AGENT \
  -by "Wei Lim" -reason "Clean-up job, ticket 4711" "action=db.query delete"
ailogmon decisions -decision-log baseline.json.decisions.jsonl -agent AGENT
```

```
1  2026-12-25T09:30:00Z  baseline_approve  tenant "acme" agent "AGENT"
    approved:       action=db.query delete
    by:             Wei Lim
    reason:         Clean-up job, ticket 4711
    OS account:     ailogmon (uid 1000)
1 of 1 decisions shown. Hash chain: valid. Signatures: not checked.
```

`decisions` prints the oldest record first. `-tenant` and `-agent` filter, `-json` prints a JSON array, and `-public-key FILE` also checks the signatures. If the log fails its check, the command prints no records, only an error, and the exit code is 1. The same goes for a file without any decision. A filter that matches nothing is not an error.

Put all flags of `approve` before the first behaviour. If a flag comes later, or a behaviour you name is not pending, `approve` stops and changes nothing.

## What a record holds

- The time (UTC), tenant, agent and action.
- The operating system account that ran the command. The user ID is reliable. If the system has no name for the ID, the name comes from `$USER`.
- For an approval: each approved behaviour as `baseline list` shows it, so redacted, and `-by` and `-reason`. Both are required, on one line, up to 200 and 1,000 bytes. Control characters are refused.
- For a profile: its ID, agent version, `proposed_by`, `approved_by`, approval time, and the digest of the file. With the default digest you can compare it with `sha256sum profile.json`. A change of only spaces is also a change.

Personal data and secrets in the reason are [redacted](baseline.md#redacted-values) by pattern, so some can remain. **`-by` is not redacted**, and neither are the names in a profile: they are there to name a person.

## The file

The default is `<baseline-file>.decisions.jsonl`, with mode 0600. `-decision-log FILE` changes it. Give `serve`, `import` and `approve` the same one. Without `-baseline-file` and `-decision-log`, `serve` and `import` record nothing.

Each record has a sequence number and the hash of the record before it. With `-signing-key` it is also signed. Use the same key for `serve`, `import` and `approve`: a signed log refuses records without a signature, and an unsigned record after a signed one is `TAMPERED`, also without `-public-key`. Records from before you turned signing on are `TAMPERED` with `-public-key`, so start a new log when you turn it on.

`ailogmon verify` checks decision logs too, alone or together with evidence files, and reports them separately ([evidence.md](evidence.md)).

- **Order.** An approval is on disk before the baseline file changes. If saving the baseline then fails, the command says so. Run it again: this is safe, and the log then has two records.
- **Damaged log.** AILogMon never replaces a log or adds to one that fails its check. `approve` then changes nothing. `serve` and `import` log an error and go on without the record, and try again at the next start. Keep the damaged file, find out why, and move it away to start a new log.
- **Signatures are not checked before writing.** `approve`, `serve` and `import` check the hashes, and that no unsigned record follows a signed one. They do not check signatures against a public key, so they can add to a log that holds a made-up signature. Run `ailogmon verify -public-key FILE` or `ailogmon decisions -public-key FILE` to find that.
- **Cut last line.** After a crash the last line can be cut short. The error names the line. Keep a copy of the file, remove that line, and run the command again. An approval in a cut line never reached the baseline.
- **In use.** Only one process can write at a time. Another one stops with "in use by another process" and changes nothing: run it again. The locks are on `<file>.lock` of the log and of the baseline file, and these files stay in place.
- The log must be a regular file, not a link, in a directory that exists.

## What this does not prove

- **Who it was.** `-by` is what the operator typed. Nobody checks it. The account helps, but people can share one. Only the signing key binds a record to somebody: to whoever can use the key.
- **That it is complete.** The newest records, or the whole log, can be removed unseen. Note the last sequence number and head that `verify` prints in another place. Without a signature, whoever can write to the file can also rewrite all of it.
- **That every change is in it.** These are not recorded:
  - What an agent does while it is learning becomes normal without a person.
  - `-baseline-auto-absorb` adds new behaviour after one anomaly, without a person.
  - Someone can edit the baseline file directly.
  - A profile that is removed. A record says that a profile was loaded at that time, not when its use ended.
- **That the approval was still in the baseline later.** Stop `serve` before you approve. If it runs, it overwrites the baseline file, but the record stays.
- **That two people agreed.** AILogMon refuses a profile whose `proposed_by` and `approved_by` are the same text, but it does not check who they are. For a baseline approval there is only one person.
