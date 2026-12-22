# hitch

A Rust CLI that starts AI coding agents (Claude Code first) with a per-context config directory and, for Bedrock contexts, a hitch-managed AWS identity.

The decisions behind hitch, including its security requirements (ADR-002), are in `docs/project_notes/decisions.md`. Read the ones a change touches before changing anything. Open work is in GitHub issues.

## Working rules

- **Test first.** For each behaviour: write the test, run it, and see it fail for the intended reason. Then write the least code that passes. A test that passes on its first run proves nothing yet: break the code it guards, confirm the test fails, then restore.
- **Written from scratch.** Don't copy code from other projects. Verify AWS and Claude Code behaviour from their own docs or a live test, not from another repo.
- **Ask before adding a crate.** When a crate seems worth it, propose it and wait for approval. Say what it would replace, what it pulls in, and why it beats the standard library or code we'd write ourselves. Already approved: the dependencies in ADR-003. Turn off default features that aren't needed.
- **Security-relevant code.** `unsafe` is forbidden. `unwrap` and `expect` are denied outside tests. Secret-holding types have redacted `Debug` output. Error messages escape the values they quote.
- **Isolated tests.** Tests never touch the real home directory, `~/.aws`, the keychain or the network. Use fresh directories under the system temp directory, and pass environment lookups in as functions.

<!-- dev-workflow:begin. /dev-workflow:adopt rewrites this block from the plugin, so change it there (github.com/bhendo/claude-plugins, plugins/dev-workflow). This project's own rules go in "Workflow Specifics" after the block. -->

## Delivery Workflow

This repo follows the [dev-workflow](https://github.com/bhendo/claude-plugins/tree/main/plugins/dev-workflow) delivery loop. Where the plugin is installed, `/dev-workflow:deliver` runs it; the rules below hold either way.

- Every change, however small, goes through the loop: file a GitHub issue (`gh issue create`), branch from `origin/main` in a worktree, implement with regression tests, bring the project notes up to date, simplify what changed (`/simplify`), pass the gate (see Workflow Specifics), open a PR that references the issue, and wait for review. Never merge a PR yourself
- Never commit to `main`. PRs merge with a merge commit, the only method the repo allows; the PR title becomes the commit's subject and the PR body its message. The `Protect main` ruleset rejects every direct push, with no bypass, so all changes, project notes included, go through a PR
- The PR body is the record of the change, and the only one: what changed and why, what was decided or left out, and how it was tested. There is no work log to keep beside it
- Branch names: `<type>/<issue-number>-<short-description>`, where type is `feature`, `bug`, `chore`, `refactor`, `docs`, etc. (e.g. `feature/42-add-dark-mode`, `bug/15-fix-save-crash`)
- One worktree per task: `claude -w <name>` (or EnterWorktree) checks out `origin/main` in `.claude/worktrees/<name>` on a `worktree-<name>` branch. Rename it to the convention with `git branch -m`
- Keep a branch current by rebasing onto `origin/main` and pushing with `--force-with-lease`; never merge `main` into a branch. `git log --first-parent main` then reads one commit per PR, and merged branches stay ancestors of `main`, so `git branch -d` and worktree removal see them as merged
- Commit subjects: `<type>: <what changed> (#<issue>)` with `feat`, `fix`, `test`, `refactor`, `docs` or `chore`
- Design docs live in `docs/plans/` and are committed. Implementation plans are working documents: never commit them

## Project Memory

`docs/project_notes/` holds what a session can't read off the code, so the next one doesn't relearn it:

- **decisions.md**: ADRs with context and trade-offs. Check it before proposing an architectural change; if a proposal conflicts with an ADR, say so and why the decision should change
- **key_facts.md**: configuration, internals and gotchas. Check it when debugging, and add what took effort to find out, including the lesson of a bug you fixed
- **The notes say what is true now.** When a change makes one wrong, fix it in the same PR: correct or delete the fact, mark a replaced ADR `superseded by ADR-NNN` in its heading, and delete a design doc in `docs/plans/` whose design is gone. Past work is in `git log --first-parent main` and the issues, not in the notes

When debugging, instrument with logging before attempting a fix, and confirm the fix is actually running.

<!-- dev-workflow:end -->

## Workflow Specifics

- **Gate:** `make check`. CI runs its targets on every PR and on `main` (ADR-023)
- **Merge policy:** the repo is public, under the maintainer's own account, so the `Protect main` ruleset needs no paid plan. The ruleset matters because agents push with the maintainer's credentials. See [merge-policy.md](https://github.com/bhendo/claude-plugins/blob/main/plugins/dev-workflow/docs/merge-policy.md) for the rest
- **Toolchain:** stable Rust 1.100.1, pinned in `rust-toolchain.toml` and `mise.toml`. With mise, run `mise trust` once in the main checkout; worktrees under `.claude/worktrees/` are covered by it. A new worktree has its own `target/`, so its first build compiles every dependency
- **Live checks** against AWS run the hitch binary with a config file kept outside the repo (see key_facts.md, "Live checks"). Never copy its account, start URL or role names into the repo. `make test-real-aws-cli` checks the installed AWS CLI without an account or the network (ADR-026)
- **No real identifiers in the repo**, private or not: fixtures use AWS's documentation account IDs (`111122223333`) and `example.awsapps.com`. The maintainer's gitleaks pre-commit hook flags secret-shaped fixtures: prefer obviously fake values such as `fake-secret-key`, and list a fixture that must look real in `.gitleaksignore`. Never commit with `--no-verify`
