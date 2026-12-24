---
name: pr-pipeline
description: Take a code change from request to an open pull request through three back-to-back agents, pr-coder, pr-reviewer and pr-tester, with the secure-coding plugin's scans as a gate. Use when asked to write, build or fix something in this repository as a pull request, or to review and test an existing one.
argument-hint: "[task description | PR number]"
---
# PR pipeline

Request: $ARGUMENTS

You run the stages, make the commits and open the pull request. The agents do the work. Run one stage at a time and wait for each result, because each stage needs the one before it. If the named agent types are not available, start a general agent and tell it to follow the matching file in `.claude/agents/`, including its tool limits.

## 0. Set up

- For an existing pull request, first read its author and head repository with `gh api repos/{owner}/{repo}/pulls/{n}`. If the head is a fork, or the author is not a maintainer (`ppdkotak` or `piyushppd`), do not check it out and do not run its code. Fetch only the diff, run stage 2, report the result, and stop. GitHub Actions tests that code without secrets.
- For a new change, start a branch from the right base. Use `main` unless the change needs an open stacked branch. The working tree must be clean.
- Write down the task and 2 to 6 acceptance criteria that can be checked. Give the same text to every stage.
- Make a scratch folder outside the repository with `mktemp -d`. Save the secure-coding plugin's standards there with `scripts/pr-security.sh --standards`, and give the path to every stage.
- Copy `scripts/pr-security.sh` from the base commit into the scratch folder with `git show <base>:scripts/pr-security.sh`. Always run that copy, so that the change cannot loosen its own gate. If scanners are missing, run `scripts/install-security-tools.sh`.

## 1. Code: pr-coder

Give it the task and criteria. Afterwards, read `git status` and commit the result with a sign-off (`git commit -s`). For an existing maintainer pull request, skip to stage 2.

After every commit to product code, run `bash <scratch>/pr-security.sh <base>`:

- FAIL with new findings: send them to pr-coder. This counts as a trip back.
- FAIL because scanner config, accepted risks or suppressions changed: undo that change. If it is needed, stop and ask the person.
- BLOCKED: a scanner could not run. This is never a pass. If the network blocks vuln.go.dev, set `GOVULN_DB=https://storage.googleapis.com/go-vulndb`, which serves the same data. If it is still blocked, open the pull request as a draft, and mark it ready only when the `security-gate` check passes on GitHub.

Findings that are already in the base do not block. Name them in the pull request, but do not fix them there.

## 2. Review: pr-reviewer

Write `git diff <base>...HEAD` to a file in the scratch folder. The reviewer has no shell, so also save the output of `git grep -n` for the callers of each function the change touches. Give the reviewer the task, the criteria and those paths. Do not pass on the coder's summary, because it biases the review.

On CHANGES, send the findings to pr-coder, commit the fix, and review again.

## 3. Test: pr-tester

Give it the task, the criteria and the base commit. Afterwards, check with `git status` that it changed only `_test.go` files and test data, and revert anything else. Commit tests that it added.

On FAIL, send the failures to pr-coder, commit the fix, and go back to stage 2.

## Finish

- The final commit needs both verdicts. If the tester added tests, have the reviewer look at that extra diff. Any change to product code after a verdict needs both stages again.
- Allow at most 3 trips back to pr-coder. Then stop and report what is still failing. Do not open the pull request as ready.
- Run `scripts/pr-gate.sh` and the security gate on the final commit yourself. Do not rely on an agent's report of them.
- For a new change, push the branch and open the pull request. Put in the body: what changed and why, a table of the three stages and the security gate with results and rounds, any pipeline files that the gate says a maintainer must read, the findings fixed, the open notes, and what was not tested. Follow your session's rules on attribution and reviewers. For an existing pull request, report the verdicts to the person who asked, and push fixes only if they asked for fixes.
- Never approve or merge. A person does that.
