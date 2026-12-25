# Learned baseline

Besides checking each action against the agent's declared profile, AILogMon learns how each agent normally behaves and reports when it does something new. This is detector D2 in the evaluation plan.

## What it learns, per agent

| Behaviour | Example | Finding when new |
| --- | --- | --- |
| Tools used | `db.query` | `baseline_new_tool` |
| Tool and action | `db.query delete` | `baseline_new_action` |
| Tool, action and data class | `slack.post send confidential-pii` | `baseline_new_data_class` |
| Argument facts (`ailogmon.args.*`) | `sharepoint.share scope=anyone` | `baseline_new_argument` |
| Outbound destinations | `https://slack.com/archives/C-shared-ext`, `mailto:acme.sg` | `baseline_new_destination` |
| Tool sequences in a session | `kb.search -> data.export_all` | `baseline_new_transition` |
| Tool calls per session | 40 calls | `baseline_rate_spike` |

Destinations are cut to scheme, host and two path segments, so a new channel or bucket is new, but a new message ID is not. Email addresses are reduced to their domain. Personal data and secrets that remain in a destination are redacted. Argument facts are categories that the agent SDK sets, such as `ailogmon.args.scope=anyone`. They should never be raw argument values, but nothing stops an SDK from sending them, so personal data and secrets in them are redacted and the result is cut to 64 bytes. See [Redacted values](#redacted-values).

A session is a spike when its tool calls exceed twice the largest learned session or the mean plus four standard deviations, whichever is higher.

New behaviour is a `medium` anomaly. It is `high` for sensitive data classes, for delete and share actions, and for new outbound behaviour with confidential data.

## Cold start

An agent learns until it has been seen for at least 7 days (`-baseline-min-learn`) **and** in at least 50 sessions (`-baseline-min-sessions`). A busy agent leaves learning after a week; a quiet one learns for longer, up to 30 days (`-baseline-max-learn`). Nothing is reported while an agent is learning; the declared-profile rules still apply from the first event.

When learning ends, AILogMon reports `baseline_active` and, for each declared tool the agent never used, `baseline_unused_declared_tool`. These are least-privilege recommendations to narrow the profile.

## Protected growth

- An event that broke the declared profile is never learned, so the baseline can never grow past the approved profile. Slowly repeating a violation does not make it normal.
- Once active, a new behaviour inside the profile is reported once and kept as **pending**. It joins the baseline only when someone approves it. `-baseline-auto-absorb` adds it straight after its first anomaly instead. No person approves that, and it is not in the [approval history](approvals.md).
- Rate statistics learn only from sessions without violations and below the spike limit.

## Keeping and approving baselines

```sh
ailogmon serve ... -baseline-file /var/lib/ailogmon/baseline.json   # saved every minute and on shutdown
ailogmon baseline list -baseline-file /var/lib/ailogmon/baseline.json
ailogmon baseline approve -baseline-file /var/lib/ailogmon/baseline.json -tenant acme -agent AGENT \
  -by "Wei Lim" -reason "Clean-up job, ticket 4711" "action=db.query delete"
ailogmon baseline approve -baseline-file /var/lib/ailogmon/baseline.json -tenant acme -agent AGENT \
  -by "Wei Lim" -reason "Reviewed after the release" -all
```

`-by` and `-reason` are required. Each approval is recorded in `<baseline-file>.decisions.jsonl` before the baseline changes: see [approvals.md](approvals.md).

Stop `serve` before approving: it rewrites the file every minute. Without `-baseline-file`, baselines live in memory and are lost on restart. `-no-baseline` turns the baseline off.

## Redacted values

AILogMon replaces personal data and secrets in argument values and destinations with placeholders before it stores or prints them. The baseline still compares the original values, which it holds only in memory while it handles the event. If redaction changed a value, its key ends with a fingerprint, so two different values stay two behaviours:

```
argument=crm.note note=[EMAIL]#h3fa9c1d2e4b7
destination=https://crm.example/[USER]@acme.sg#h0b7de2519ac4
```

Findings and `ailogmon baseline list` show this form, and `approve` takes it as `list` prints it. Quote it in the shell. The tenant and agent are part of the fingerprint, so the same value has a different one for each agent. An argument and a destination never share one.

A value that redaction does not change has no fingerprint, except in two cases:

- The value itself ends like one (`#h` and 12 hex digits). AILogMon adds its own after it, so an agent cannot copy a fingerprint to pass a new value off as a known one.
- The value has bytes that are not valid text, such as `%ff` in a path, or an argument that the 64-byte limit cuts inside a character such as `é`. The fingerprint keeps apart values whose shown text is the same.

Two arguments are the same behaviour exactly when their first 64 bytes are equal. Two destinations are the same when scheme, host and two path segments are equal before redaction. Most destinations need no fingerprint: a secret in the query is not part of the destination, and `mailto` is only a domain, never a subject or body, which findings and events show as `[TEXT]`. A `mailto` host without a dot, such as `intranet`, looks like a user name, so it is shown as `mailto:[USER]` with a fingerprint. A destination over 8 KiB is compared whole, but shown cut, with `[TRUNCATED]` and a fingerprint. [ingest.md](ingest.md#redaction-of-resource-uris) lists what is redacted in a URI.

**The key file.** The fingerprint is an HMAC under a random key, because a plain hash of a phone number or NRIC can be reversed by trying every number. The key is in `<baseline-file>.key`, for example `/var/lib/ailogmon/baseline.json.key`. It is created on first use with mode 0600 and reused after that. It can be a symbolic link only to a file in the same directory or below it, by a relative path; AILogMon refuses any other link. Without `-baseline-file` the key is only in memory.

- **Protect it.** Anyone who has the key and the baseline file or the findings can test guesses of the redacted values.
- **If you lose it**, AILogMon creates a new key at the next start. Learned and pending values that were redacted no longer match, so each alerts once more when it is next seen and needs approval again. Everything else in the baseline still works. The old entries stay in the file, unused.
- **If it is damaged or cannot be read**, AILogMon stops with an error and does not replace it. Restore it from a backup, or delete it to accept a new key.
- Run `ailogmon baseline` as the same user as `serve`, because either can create the files.

**Upgrading.** Baseline files from older versions hold destinations, and before that also arguments, as they arrived. They are converted when loaded, and the raw values are gone from the file after the next save (within a minute for `serve`). Learned and pending behaviours are kept and do not alert again, with one exception: a value with bytes that are not valid text, or an argument that the 64-byte limit cut inside a character. The old file has lost part of it, so that value alerts once more and its old entry stays in the file, unused. Older versions cut arguments at 64 bytes, possibly through a secret, so an argument of that length is shown as `[TRUNCATED]#h...` until it is seen again. Backups of the old file still hold raw values: delete them when you no longer need them. Older versions of AILogMon cannot read the new file, so keep a backup until you are sure that you will not go back.

## Limits in this version

- Redaction is pattern based, so it can miss personal data such as names, and secrets of an unknown form. Send categories, not content.
- One baseline per agent, across its versions.
- No seasonality: a month-end spike is a spike unless a past month end is in the baseline.
- Baselines are not yet signed or chained like evidence. Approvals are: see [approvals.md](approvals.md).
