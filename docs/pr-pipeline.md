# Pull request pipeline

Three Claude Code agents take a change from request to pull request, one after the other. A maintainer approves and merges.

| Stage | File | Can change | Result |
|---|---|---|---|
| Code | `.claude/agents/pr-coder.md` | Code and tests | A change that passes `scripts/pr-gate.sh` |
| Security gate | `scripts/pr-security.sh` | Nothing | PASS, FAIL or BLOCKED |
| Review | `.claude/agents/pr-reviewer.md` | Nothing: it has no shell or edit tools | APPROVE or CHANGES |
| Test | `.claude/agents/pr-tester.md` | Tests only | PASS or FAIL, with commands as evidence |

Start it in Claude Code with `/pr-pipeline <what to build>`, or `/pr-pipeline <PR number>` to review and test an open pull request. A problem goes back to the coder, at most three times.

## Security gate

The gate runs the audit from the [secure-coding plugin](https://github.com/piyushppd/claude-code-secure-coding) (gitleaks, Trivy and Semgrep) at a pinned commit, then gosec and govulncheck. All five scanners are required. If one can't run, the result is BLOCKED, not a pass.

It compares the base commit with the change and fails on findings that the change adds. Findings that were already there are listed. It also fails if the change edits scanner config, `.security-exceptions.tsv` or an inline suppression, so that a maintainer decides on those.

Run it locally:

```
scripts/install-security-tools.sh     # Linux x64; on macOS use Homebrew
scripts/pr-security.sh
```

GitHub Actions runs the same gate on every pull request (`.github/workflows/security.yml`). It takes the gate scripts from the base commit, so a pull request can't loosen them. The workflow file itself comes from the pull request, so read any change under `.github/`.

To accept a risk or a false positive, a maintainer merges that change despite the failed check.

## Limits

- The agents run on a maintainer's Claude plan, in their own session. GitHub Actions holds no Claude key, so an outside pull request can't start an agent.
- Code from forks is never checked out or run by the agents. They only read the diff.
- "Tests only" for the tester, and "do not push" for the coder and tester, are instructions that the main session checks. They are not a sandbox.
