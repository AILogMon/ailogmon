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

Destinations are cut to scheme, host and two path segments, so a new channel or bucket is new, but a new message ID is not. Email addresses are reduced to their domain. Argument facts are categories that the agent SDK sets, such as `ailogmon.args.scope=anyone`. They are never raw argument values, and are cut to 64 characters.

A session is a spike when its tool calls exceed twice the largest learned session or the mean plus four standard deviations, whichever is higher.

New behaviour is a `medium` anomaly. It is `high` for sensitive data classes, for delete and share actions, and for new outbound behaviour with confidential data.

## Cold start

An agent learns until it has been seen for at least 7 days (`-baseline-min-learn`) **and** in at least 50 sessions (`-baseline-min-sessions`). A busy agent leaves learning after a week; a quiet one learns for longer, up to 30 days (`-baseline-max-learn`). Nothing is reported while an agent is learning; the declared-profile rules still apply from the first event.

When learning ends, AILogMon reports `baseline_active` and, for each declared tool the agent never used, `baseline_unused_declared_tool`. These are least-privilege recommendations to narrow the profile.

## Protected growth

- An event that broke the declared profile is never learned, so the baseline can never grow past the approved profile. Slowly repeating a violation does not make it normal.
- Once active, a new behaviour inside the profile is reported once and kept as **pending**. It joins the baseline only when someone approves it. `-baseline-auto-absorb` adds it straight after its first anomaly instead.
- Rate statistics learn only from sessions without violations and below the spike limit.

## Keeping and approving baselines

```sh
ailogmon serve ... -baseline-file /var/lib/ailogmon/baseline.json   # saved every minute and on shutdown
ailogmon baseline list -baseline-file /var/lib/ailogmon/baseline.json
ailogmon baseline approve -baseline-file /var/lib/ailogmon/baseline.json -tenant acme -agent AGENT "action=db.query delete"
ailogmon baseline approve -baseline-file /var/lib/ailogmon/baseline.json -tenant acme -agent AGENT -all
```

Stop `serve` before approving: it rewrites the file every minute. Without `-baseline-file`, baselines live in memory and are lost on restart. `-no-baseline` turns the baseline off.

## Limits in this version

- One baseline per agent, across its versions.
- No seasonality: a month-end spike is a spike unless a past month end is in the baseline.
- Baselines are not yet signed or chained like evidence.
