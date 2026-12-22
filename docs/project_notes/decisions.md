# Architectural Decisions

Entry format: `### ADR-NNN: <decision> (YYYY-MM-DD)`, then **Context**, **Decision**, and **Consequences** bullets (add **Alternatives Considered** when there were real ones). Newest first; number each one after the highest.

When a later ADR replaces one, leave its text and add that to its heading: `(YYYY-MM-DD, superseded by ADR-NNN)`.

The security requirements are in ADR-002; code cites them by number.

## Entries

### ADR-026: hitch shares the AWS CLI's SSO sign-in, and the CLI makes its AWS calls (2026-12-21)

**Context**
- hitch kept its own SSO tokens (ADR-001, ADR-009), so a person signed in once for hitch and again for the AWS CLI and everything else that reads `~/.aws/sso/cache`. An issue asked whether to share that sign-in. The maintainer decided on 2026-12-21 that hitch should, and left how open.
- Once the token lives in `~/.aws/sso/cache`, hitch's own sign-in and renewal code protects nothing: the file is the CLI's, written in place without a lock, in a `0755` directory, whoever reads it.
- Checked offline on 2026-12-21 against AWS CLI 2.44.5, with a local endpoint or proxy answering as AWS:
  - An inherited `AWS_ENDPOINT_URL` sent the SSO access token, and on renewal the refresh token and client secret, to that endpoint. `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true` stopped it for the environment, for a profile's `endpoint_url` and for `[services]` sections, and won over `ignore_configured_endpoint_urls = false` in the config file.
  - The CLI finds a sign-in by the session's name alone: `$HOME/.aws/sso/cache/<SHA-1 of the name>.json`, wherever `AWS_CONFIG_FILE` points. Its credential cache, `$HOME/.aws/cli/cache`, follows `HOME` too.
  - A profile's `role_session_name` and `duration_seconds` reached `sts:AssumeRole` as written. Without the first, the session was named `botocore-session-<time>`.
  - With stdin closed, the CLI never prompted for a missing, expired or refused sign-in; it exited 255 within 0.3 seconds. With `mfa_serial` in a profile and a terminal, it asked for a code on `/dev/tty`.
  - A call to an endpoint that never answers took 180 seconds by default, 9 with `--cli-connect-timeout 3 --cli-read-timeout 3`, and 46 when the profile set `max_attempts = 10`. `AWS_MAX_ATTEMPTS` in the environment overrides the profile.
  - A refused `AssumeRole` exited 254 and printed no credentials: there was no fallback to the source profile.
  - `aws sso logout` signed out of every session and deleted every SSO token. Chained-role credentials stayed in `cli/cache` and were still served.
  - A tool manager's `aws` shim exited 1 when run from a directory whose config it didn't trust. From `/`, with only `HOME` and `PATH=/usr/bin:/bin`, it ran.
  - 125 of 125 lookups run at once across an expired access token succeeded when the renewal returned the same refresh token, as AWS did on 2026-12-11.
- From the CLI's changelog: `aws configure export-credentials` arrived in 2.9.0 and the endpoint settings in 2.13.0.

**Decision**
- **One sign-in.** An `[sso.<name>]` table is the AWS CLI's `sso-session` of the same name. The CLI holds the token and renews it. `hitch login` runs `aws sso login --sso-session <name>`, and hitch has no sign-in or renewal code of its own.
- **Session names may have capitals.** The CLI takes any non-empty session name and names the token file after it as written, so `Work` and `work` are different sign-ins. hitch takes letters of either case, digits, `-` and `_`, where a context name is lowercase only. It names a lock file after each session, and some file systems ignore case, so a config with two names that differ only by case is refused. A session whose CLI name has other characters can't be shared under that name.
- **The `aws` binary makes every AWS call** (`aws_cli.rs`): `aws configure export-credentials --format process` for a context's credentials, `aws sts get-caller-identity` for the identity check (R7) and the session name (ADR-013), and `aws sso list-accounts` and `list-account-roles` for setup. The AWS SDK crates and `tokio` are gone (ADR-006).
- **A config file of hitch's own.** The CLI never reads `~/.aws/config` for hitch. For each call hitch writes a config file from its own checked values (R1, R2) and names it with `AWS_CONFIG_FILE`: the `sso-session`, a `permission-set` profile, and for a chained role a `chained` profile with `source_profile`, `role_arn`, `role_session_name` and `duration_seconds = 3600`. A profile's retry settings, MFA device or endpoint in `~/.aws/config` can't reach hitch's calls, and the identity check still compares against what hitch's config says. The chained profile is written only once hitch knows the session name, so the CLI can't assume the role under a name of its own. A context's file is `contexts/<name>/aws/cli-config`. A sign-in and setup's check use `sso/<name>.config`, which is deleted afterwards.
- **A bounded child process.** The CLI runs from `/`, with stdin closed and an environment hitch builds: the home directory, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE=/dev/null`, `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true` (R8), `AWS_EC2_METADATA_DISABLED=true`, `AWS_MAX_ATTEMPTS=3`, `AWS_RETRY_MODE=standard`, an empty `AWS_PAGER`, `AWS_CLI_AUTO_PROMPT=off`, `PATH=/usr/bin:/bin`, and from hitch's own environment only the proxy and certificate variables. Each attempt gets a 3-second connect and a 5-second read timeout, and hitch kills a run at its deadline (ADR-011).
- **The binary is found once, at launch.** hitch takes the first `aws` in the absolute directories of its own `PATH`, checks that it answers `--version` as AWS CLI 2.13.0 or later, and writes its path and the home directory into the `credential_process` line (`--aws-cli`, `--home`), as it does its own path (ADR-005). `hitch creds` uses those and never the harness's `PATH` or `HOME`, and doesn't check the version again.
- **Output.** Credentials go to `sts get-caller-identity` in its environment, and an access token goes to a listing in a private file under the data root that is deleted afterwards (`--cli-input-json`); neither is ever an argument (R4). hitch reads the CLI's stdout as data. Of its stderr hitch shows only AWS's own error code and message, cut to 300 characters. It recognises the three wordings that mean only a new sign-in helps and five network failures, and reports anything else by exit status alone, with the command that shows it: the CLI's text can quote a response, and a response can hold credentials.
- **hitch keeps** the per-context credential cache and its lock (ADR-011, ADR-012), the identity check before anything is cached (R7, ADR-010), and the rule that a failed chain never falls back (ADR-013).
- **A sign-in to somewhere else is never used or replaced.** If the CLI's token under a session's name is for another start URL or region, every command that would use or replace it stops with an error, and `hitch status` says so. The CLI would otherwise send that token to this session's portal, and a new sign-in would overwrite it. The check sits where hitch writes the CLI's config file, which every run that uses a sign-in needs, and where a listing takes the access token.
- **`hitch logout` deletes hitch's cached credentials only.** It doesn't run `aws sso logout`, which ends every sign-in the person has. It says when the CLI is still signed in.
- **Reading the token file.** `hitch status` and setup's listings read `~/.aws/sso/cache/<SHA-1 of the name>.json`, never write it, and treat a file they can't read as no sign-in. If setup can't get an access token even after the CLI signed in, it asks for the account ID and permission set name instead of listing them. A token the portal still refuses after a new sign-in is an error: typing the answers wouldn't help.
- **Tokens from before.** `sso/<name>.json` files, which hold a refresh token, are deleted at the session's next launch, login or logout.
- **Tests.** The credential logic runs against a scripted fake of the `Aws` trait. `aws_cli.rs` and `tests/cli.rs` run a stand-in script, `tests/fake-aws`, that records its arguments, environment, working directory, config file and stdin. `make test-real-aws-cli` runs the real CLI with no account and no network, to check that it still takes hitch's config and environment and words its failures as hitch expects.

**Alternatives Considered**
- Keeping the SDK and reading and writing the CLI's token file. hitch would own an undocumented file format and renew a token the CLI also renews, without a lock the CLI honours, and would keep 113 crates for it. It is the fallback if the CLI proves unreliable in the live checks.
- Pointing the harness's AWS config straight at the CLI. Renewals would then skip hitch's cache and its time limit, and would run the CLI with the harness's environment, endpoint variables included.
- Naming a profile from `~/.aws/config` in a context. That imports whatever the profile sets, and the identity check would only confirm that the CLI did what the profile says.
- Running `aws sso logout` from `hitch logout`.
- A private home directory for the CLI, with only its token cache linked in, to keep its credential cache under hitch's rules. The token beside that cache reaches every role the person has, so the cache adds no exposure worth the extra moving parts.

**Consequences**
- A Bedrock context needs AWS CLI 2.13.0 or later on `PATH` at launch. Dev contexts, `hitch status`, `hitch logout` and `hitch context delete` don't.
- `Cargo.lock` went from 162 packages to 22, and building hitch no longer needs a C compiler for TLS.
- The client is no longer pinned by `Cargo.lock`: the CLI updates under hitch. The version check and `make test-real-aws-cli` are the guards. A failure the CLI rewords is reported by exit status, so a launch would then stop instead of signing in.
- Each run of the CLI costs about 0.2 seconds. A lookup that misses hitch's cache makes one run, or three for a chained role without `session_name`. Measured with a local proxy answering as AWS: a launch took 0.7 seconds for a permission set and 1.2 for a chained role.
- The CLI's files are outside R3: the token file is `0600` in `0755` directories and written in place. `~/.aws/cli/cache` also holds the role credentials the CLI fetched for hitch, which `hitch logout` doesn't delete and which expire on their own.
- The CLI renews the token without a lock. If AWS ever replaced the refresh token on renewal, lookups renewing at once could end the session, and a new login would fix it (ADR-012).
- `hitch logout` no longer signs anyone out, and a sign-in is the CLI's own conversation with the terminal: hitch can't check or escape what the CLI prints there.
- `AWS_CA_BUNDLE` now reaches hitch's own calls, which the SDK route never read (ADR-006).
- Not yet checked against live AWS: a session on Bedrock that runs past an hourly renewal, and the chained role's session name in CloudTrail. Both need the maintainer's sign-in.

### ADR-025: A context can have Claude Code ignore a repo's own settings (2026-12-15)

**Context**
- Once a folder is trusted, its `.claude/settings.json` can undo the environment hitch builds, and `--setting-sources user` stopped every case tested (ADR-017). ADR-017 left that to the person, because the flag also drops a repo's legitimate settings. For a project whose code isn't trusted, losing those is the better trade.
- Live checks (Claude Code 2.1.341, 2026-12-15), using `SessionStart` hooks that write marker files and a local listener that captured what Claude Code would send to the API:
  - With `--setting-sources user`, the hooks in a repo's `.claude/settings.json` and `.claude/settings.local.json` didn't run; its `CLAUDE.md`, `CLAUDE.local.md`, skills, agents and commands weren't sent; and `claude mcp list` didn't list its `.mcp.json` servers. The config directory's own hooks ran and its `CLAUDE.md` was sent. ADR-017 recorded a repo's `CLAUDE.md` still loading; Claude Code's docs say the flag turns it off, and this check agrees.
  - Claude Code uses the last `--setting-sources` on its command line, written as `--setting-sources x` or `--setting-sources=x`.
  - `attach`, `daemon`, `kill`, `logs`, `respawn`, `rm` and `stop` work only as the first argument; `daemon` and `kill` aren't in `claude --help`. After `--setting-sources user`, Claude Code read them as a prompt and started a session. With the option after their arguments, `attach`, `logs`, `respawn` (also with `--all`), `rm` and `stop` each did its job on a running session, `daemon status` and `daemon stop` worked with a warning that they ignored it, and `kill` with an unknown id reported it as it does without the option. Straight after the command, `rm` refused it as an unknown option, and `attach`, `logs`, `respawn` and `stop` took it as the session's name. `rm`'s options take values, and with `--discard-unpushed` left without its value, `rm` refused to run rather than take the option as that value.
  - The option carried over to a session started with `--bg`, to one restarted with `respawn`, and to sessions dispatched from agent view, given before or after `agents`. Sessions dispatched from the agent view that `attach` opens (with ←) loaded every source, unless the option followed `attach`'s arguments.
  - After `--`, the option is part of the prompt, and every source loads.
  - Through hitch itself (this decision's build, a scratch home and config), a context with `ignore_repo_settings` loaded only user settings in print mode, with `--bg`, and in sessions dispatched from agent view and from `attach`. A context without it loaded every source. `stop`, `rm` and `logs` worked on its background session.
  - No environment variable or user setting does what the flag does (Claude Code's settings and environment variable references, read 2026-12-15).

**Decision**
- Requirement R11. `ignore_repo_settings = true` in `[contexts.<name>]`, for any context, off by default. Every launch for such a context passes Claude Code `--setting-sources user`: first, or last when the first argument is one of those seven commands.
- Such a launch is refused when its arguments contain `--setting-sources` in either form, because it would replace hitch's, or when they start with one of those commands and contain `--`.
- The key's name doesn't name a Claude Code flag, so a later harness can map it to its own way of ignoring a repo's settings.

**Alternatives Considered**
- **On by default.** It would end ADR-017's limitation for everyone, but drop every repo's shared permissions, hooks, `CLAUDE.md` and skills, which most repos a person works in are meant to have.
- **The option last everywhere.** After `--` it becomes part of the prompt, and an option the person left without its value, such as a trailing `--model`, would take it as that value.
- **The option first everywhere.** The seven first-argument commands would become prompts.
- **Letting a person's own `--setting-sources` through.** Claude Code would use theirs, so a flag in an alias or a pasted command would quietly undo the context's setting.
- **`--restricted`.** It ignores the context's own settings too, and removes the tools that run commands.
- **`[contexts.<name>.claude] setting_sources = "user"`.** Exact, but it puts Claude Code's flag values in hitch's config.

**Consequences**
- The first-argument commands are a fixed list, of the kind ADR-014 rejected for variables. Here a command missing from it gets the option first and starts a session that has only user settings, with the command as its prompt: confusing, but no less safe. How to find such commands is in key_facts.md.
- Claude Code saves "don't ask again" answers in the repo's `.claude/settings.local.json`, which such a context doesn't read back.
- Background sessions keep the option only from Claude Code 2.1.281 (its changelog), and hitch doesn't check the version. That backgrounding an interactive session with `/bg` or ← keeps it is from Claude Code's docs, unchecked.
- `hitch context add` doesn't ask about it, and `hitch status` doesn't show it.
- It doesn't stop what the agent reads: a repo's files can still carry instructions.
- Unchecked: whether anything else a repo can supply, such as output styles, still loads.

### ADR-024: `hitch context delete` removes a context's tables and directory (2026-12-15)

**Context**
- Removing a context meant removing its tables from the config file and deleting `contexts/<name>/` by hand (ADR-019), and the directory was often forgotten. It holds the context's Claude Code sessions, memories and settings, which may be confidential to the project, and its AWS files, cached credentials and lock file.
- ADR-012 never deletes lock files.
- Comments in TOML belong to no table. `toml_edit` keeps the comment lines after a table's last key in the next table's header prefix, or after the last table in the document's trailing text. So removing a context's tables with `toml_edit` alone deletes the comments after the previous table's last key, such as its commented-out keys. If the context is last, it leaves its own commented-out keys at the end of the file, where they read as the previous context's (tried 2026-12-15). The check that the edited file holds the expected config can't see either.

**Decision**
- `hitch context delete <name>` lists what it removes: the context's tables, and its directory with the sessions, memories and settings in it. It says to stop the context's sessions first, background ones included, then asks `Delete context "<name>"? [y/N]`. Only `y` or `yes` deletes. Anything else, end of input included, deletes nothing and exits 1. The answer comes from stdin, so a pipe can answer, as with `hitch context add`. An agent's shell without input gets end of input.
- The config file is changed first, then the directory is deleted. Once the context is gone from the config, `hitch creds` fails at its first step for it. A context only in the config file, or only on disk, is deleted from where it is. That lets a run that stopped after the config change, before the directory was moved aside, be repeated, and cleans up a context removed by hand. A name that is in neither place fails without asking.
- **Config file.** The context's tables are removed with `toml_edit` (ADR-020), however they're written: with headers, as inline tables or with dotted keys.
  - A comment line touching a table with a header goes with it: one just above the header, or just after the table's last key, with no blank line between. Comments separated by a blank line stay.
  - A comment that touches both a removed table and a header that stays belongs to that header.
  - Comments between two of the context's tables go, blank lines or not: they are about the context, and keeping them would mean stitching together pieces from several places.
  - The edited file must hold exactly the old config without the context. It is written as ADR-020 writes additions, and isn't written if it changed after hitch read it.
- **Directory.**
  - The context's lock is taken first, with a launch's wait (ADR-011). A `hitch creds` in progress therefore finishes, and its result is deleted too. The step that removes the directory takes the lock as proof (ADR-012).
  - `contexts/<name>` and the directories above it must pass R3's checks, so a symlink or a directory other users can access is refused. Nothing below it is checked or followed, since Claude Code creates `0755` directories there; a symlink is deleted itself, never its target.
  - The directory is renamed to a hidden name beside it, then deleted. A deletion that fails part way therefore leaves nothing at `contexts/<name>` for a new context of that name to pick up. The error names the hidden directory and says to delete it by hand: nothing in hitch finds it again.
- **Lock file.** The context's lock file goes with the directory, an exception to ADR-012. That ADR stops two processes from each holding "the" lock on different files, and once the config no longer has the context, no new process takes this one.
- No AWS calls. The SSO session and its table stay, since other contexts may use them, and so does the AWS CLI's sign-in to it (ADR-026).

**Alternatives Considered**
- **Keeping the lock file.** It would leave a directory tree holding one empty file for every deleted context.
- **Typing the context's name to confirm.** Harder to confirm by reflex, but the name is already on the command line.
- **`toml_edit`'s own removal, or keeping every comment.** Both leave the deleted context's commented-out keys reading as another context's, the case ADR-020 guards against for additions. The first also deletes the comments after another table's last key.
- **Refusing while a session runs.** hitch can't tell whether one does.

**Consequences**
- A `hitch creds` for the context that read the config before it changed may still be running. If it hadn't taken the lock when the delete did, it can recreate `contexts/<name>/aws/creds/` with an hour of credentials after the delete. Running the delete again removes them; stopping the context's sessions first avoids it.
- Not deleted: a dev context's Claude Code login, which Claude Code keeps in the macOS keychain per config directory, and what Claude Code writes to `~/.claude/child-logs/`. hitch has no keychain code. Unchecked: whether a new context of the same name, which gets the same directory path, picks up the old login.
- Unchecked: what a running Claude Code session does when its config directory is deleted.
- A re-run doesn't find what a deletion that failed part way left in the hidden directory.

### ADR-023: CI runs the gate on Linux, with actions pinned by commit (2026-12-15)

**Context**
- The gate ran only on the machine that opens a PR, so nothing checked what was merged. hitch is used on macOS, but its code differs on Linux only in the program that opens the browser, and the repo was private then, where a macOS runner minute costs several Linux ones.
- An action runs its own code in CI, as a crate does in the build (ADR-003).

**Decision**
- `.github/workflows/ci.yml` runs the targets of `make check` on `ubuntu-latest`, on every pull request and every push to `main`: `lint` runs `make fmt` then `make clippy`, and `test` runs `make test`, side by side. The jobs call the Makefile, so CI runs exactly the local commands.
- The toolchain is the one `rust-toolchain.toml` pins (`rustup toolchain install` with no argument), so CI has no Rust version of its own.
- Two actions only, `actions/checkout` and `Swatinem/rust-cache`, each pinned to a commit SHA with its version in a comment. The workflow's token is read-only and checkout doesn't keep it in the git config.
- `Swatinem/rust-cache` caches dependency builds, with its defaults: a run saves only when no cache matched its key exactly. A PR restores what `main` saved, and one that changes the key saves a cache that only its own later runs can restore.

**Consequences**
- A macOS-only failure is caught only by the local gate, which still runs before every PR.
- A target added to the gate needs a step in the workflow.
- Pinned actions don't update themselves.
- The `Protect main` ruleset requires `Lint` and `Test`, from the GitHub Actions app only, so a PR merges only once both pass, and no other app or commit status can stand in for them.

**Alternatives Considered**
- One job running `make check`: no list to keep in step with the Makefile, but clippy's and the tests' builds would run one after the other.
- A job per target: `fmt` takes a second, but its own runner would cost a billed minute and a toolchain download on every run.
- Saving caches only from `main`: a PR that changes the key would compile every dependency from scratch on every push.
- Skipping documentation-only PRs with `paths-ignore`: once the ruleset requires the checks, a skipped run leaves them pending and blocks the merge.
- An action that installs Rust: a third place to keep the version, or `stable`, which `rust-toolchain.toml` overrides anyway.
- Dependabot for the actions: its PRs would arrive without an issue, outside the delivery loop, and two actions are few enough to update by hand.

### ADR-022: Check the context's Claude Code settings at every launch (2026-12-15)

**Context**
- Claude Code's `env` setting replaces inherited variables, and some settings supply credentials. A context's `claude/settings.json` can therefore undo the environment hitch builds (ADR-005). Claude Code and the person both change the file after it is created: Claude Code's Bedrock setup wizard, for one, writes its own `env` block into `$CLAUDE_CONFIG_DIR/settings.json`.

**Decision**
- Requirement R10. On every launch, before any sign-in except setup's, hitch reads the context's `claude/settings.json` and refuses to start the harness if it overrides what hitch sets up. A context with no `claude/` yet has the baseline's `settings.json` checked instead, since the launch would copy it (ADR-021). `hitch context add` doesn't launch, so a new context is first checked at its first launch.
- An existing context's file is checked again just before the AWS files are written, after any sign-in, as a copied file is (ADR-021).
- **Bedrock contexts** may not have an `env` entry whose name the context's env table couldn't set (R1). Unlike the env table, other names may use any characters, so a lower-case proxy variable is fine. Nor may they have the keys that supply credentials or request headers, or choose a login method or gateway. Those keys, listed in the README's settings check and in `claude_settings.rs`, come from Claude Code's settings reference, read on 2026-12-15.
- **Dev contexts** keep the shell's AWS and Anthropic variables (ADR-004), so they may only not have an `env` entry for what hitch removes or sets in every context: `HITCH_*`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*` or `CLAUDE_CODE_SKIP_*`.
- The error names the file and every key at fault, such as `env.AWS_REGION`, and never a value: an `env` block can hold an access key (R4).
- Reading the file: a missing file passes. A symlink is followed, as Claude Code follows it. Permissions aren't checked, because Claude Code creates the file `0644` inside the `0700` `claude/`. Anything but a regular file, or a file over 1 MiB, is refused. Claude Code's docs say settings files are strict JSON, and hitch parses them with `serde_json`; a file it can't parse, or whose top level or `env` isn't an object, is refused, because hitch can't tell what Claude Code would have set. The error gives the line and column, not the text.

**Consequences**
- Not covered: changes made while the harness runs (the next launch catches them), a repo's project settings unless the context ignores them (ADR-025), and keys Claude Code adds after 2026-12-15 that supply credentials or choose an endpoint. The `env` rules match by prefix, but the list of other keys is fixed.

### ADR-021: New contexts start from a one-time copy of a baseline (2026-12-15)

**Context**
- People want the same starting point in every context: a status line, hooks, preferences, perhaps a `CLAUDE.md` about their machine. Contexts never inherit `~/.claude`, because hitch must work for people who don't use it.

**Decision**
- The baseline is `$XDG_CONFIG_HOME/hitch/claude/` (by default `~/.config/hitch/claude/`), beside the config file. It is optional and may be a symlink, for example into a dotfiles repository.
- When a launch creates a context's `claude/` directory (ADR-010, step 4), hitch copies everything in the baseline into it. From then on the context owns its copy: hitch never copies into it again, and nothing is written back to the baseline.
- How it is copied: hitch fills a new owner-only directory beside `claude/` and renames it into place, so a copy that fails part way leaves no `claude/` and the next launch tries again; the existence of `claude/` is the only record that the copy ran. If another launch created `claude/` first, hitch discards its copy and uses that one. Symlinks in the baseline are followed, so the context gets regular files and directories. Directories are created `0700`, and files `0600`, or `0700` if the baseline file is executable by its owner. Anything other than a file or a directory is an error, as is nesting deeper than 32 directories or a directory that links to one containing it. Loops are found by device and inode, so the same directory linked twice side by side is copied twice. Without a baseline, `claude/` starts empty.
- The copy happens after the identity check, so a launch that fails creates no `claude/`. The copied `settings.json` is checked again (ADR-022) before the rename, because the baseline may have changed while the launch waited for a sign-in.

**Alternatives Considered**
- **Linking to shared files.** Claude Code writes its `settings.json` when you pick a model, change `/config` or enable a plugin, and it writes through a symlink. On 2026-12-15 the person's dotfiles repository held uncommitted model changes in the `settings.json` that `~/.claude/settings.json` links to. With linked files, a choice made in one project's context would change every context and land in the dotfiles repository.
- **Passing the baseline with `--settings` on every launch.** `--settings` outranks the context's own settings (ADR-017), so it would force values on every context instead of giving it a starting point.

**Consequences**
- Editing the baseline changes only contexts created afterwards. Existing contexts get files copied in by hand.
- What should stay shared is referenced from the copy: scripts by path, and `CLAUDE.md` as a one-line `@~/path/to/CLAUDE.md` import. Plugins aren't carried: `enabledPlugins` in a copied `settings.json` installs nothing, and a `plugins/` directory in the baseline would carry absolute paths into the directory it was installed in.

### ADR-020: Edit the config file with `toml_edit` (2026-12-14)

**Context**
- Setting up a context (ADR-019) adds tables to a config file the person also edits by hand, often with comments.

**Decision**
- Use `toml_edit` (`parse` and `display` features only), approved by the person, which keeps the file's comments and layout.
- New tables go at the end of the file, after any comments that follow the last key: those may be commented-out keys of the last table, which the new context would pick up if they were uncommented. A new SSO session goes just before the context that uses it.
- The edited text is parsed again and must hold exactly the old config plus the addition; otherwise nothing is written.
- The file is written to a temporary file and renamed into place, so `hitch creds` in a running session never reads half a file. If the file changed since hitch read it, nothing is written and hitch says to run it again.
- A symlinked config file, as in a dotfiles repository, has the file it points to replaced, and keeps the link. An existing file keeps its mode; a new one is created `0600`, in a `0700` directory if that is missing too.
- A file that doesn't load isn't edited. A file whose `contexts` or `sso` is an inline table can't be added to, and hitch says to add the context by hand.

**Alternatives Considered**
- Appending text without a crate. It would cover adding contexts, but not removing them later, and not a file that writes `[contexts]` some other way.

**Consequences**
- `toml_edit` shares `toml`'s parser crates, so it adds two crates: itself and `toml_writer`.
- Another writer between the change check and the rename isn't caught.

### ADR-019: Set up a context by asking questions (2026-12-14)

**Context**
- After the first real project, writing the TOML by hand for a new project was too much work.

**Decision**
- `hitch context add <name>` asks a few questions and adds the context to the config file. `hitch <name> <harness>` offers the same for a context that doesn't exist, only when the context isn't in the config file (or there is no config file), `CLAUDECODE` isn't set, and stdin and stderr are both terminals. It first asks `Set it up now? [y/N]` and lists the existing contexts; the default is no, so a typo such as `hitch apolo claude` doesn't start setting up a new project. Otherwise it fails, naming `hitch context add`. `hitch creds` never asks anything.
- Questions are numbered menus and plain lines read from stdin. Each has a default where one makes sense, and Enter accepts it. A list with one entry is chosen without asking. Typing anything but a number on the list shows only the entries that contain it, ignoring case, still with their numbers. `hitch context add` also reads its answers from a pipe; a launch asks only at a terminal.
- The questions: Bedrock or the harness's own login; the SSO session, existing or new (name, start URL, region), which is how a fresh machine gets its first; the account (`sso:ListAccounts`, signing in first if needed); the permission set (`sso:ListAccountRoles`); an optional extra role (`chain_role_arn`); and the region. The region defaults to the one the session's other Bedrock contexts use, if they all use the same one, because the identity check can't catch a wrong region. Setup doesn't ask for `env` entries or a `session_name`.
- Every answer is checked with the config file's rules (R1), and an invalid answer is asked again. Names from AWS are escaped before they're shown. If stdin ends, setup stops and nothing is written.
- **Checked, then written.** For a Bedrock context, hitch builds the new config in memory, gets the role's credentials and checks its identity exactly as a launch does (R7), and writes the config file only after that passes. A launch then carries on and fetches and checks once more, which costs two quick calls and keeps the launch code unchanged. `hitch context add` stops after writing and shows the identity it checked.
- **Nothing `hitch logout` can't reach.** `hitch logout` finds files through the config file. So the check (`Creds::check`) caches no credentials and writes its AWS CLI config under the SSO session, not the context, deleting it afterwards. A sign-in is the AWS CLI's (ADR-026): if setup signed in to a new SSO session and then fails before writing the file, it says that the CLI is still signed in.
- **Listing.** The AWS CLI reads every page of a listing, and hitch stops it after 60 seconds, so a service that keeps sending a next-page token can't keep hitch waiting. Account IDs and permission set names from AWS must pass R1, or the listing fails: AWS's rules for both are the ones hitch uses, so a failure means a response hitch doesn't understand. Account names aren't checked, and are escaped wherever they're shown. `Creds` signs in for a listing the way a launch does. A listing needs the access token itself, which hitch reads from the CLI's token file; if it still has none after a sign-in, setup asks for the account ID and permission set name instead (ADR-026).
- `context` and `sso` became reserved context names, so `hitch sso ...` can be added later without breaking configs a second time.

**Alternatives Considered**
- Arrow-key menus. They need the terminal in raw mode, which needs `unsafe` code or another crate.
- `hitch context list`: `hitch status` already lists every context with its identity and cached credentials.

**Consequences**
- A sign-in made during a setup that is then abandoned stays with the AWS CLI, like any other of its sign-ins.
- `hitch context delete` removes a context's tables and its directory (ADR-024).

### ADR-018: Bedrock contexts use global inference profiles by default (2026-12-13)

**Context**
- hitch doesn't choose the Bedrock model, but it does choose the inference profile prefix. Unless a context pins a model, Claude Code uses its built-in defaults with the cross-region prefix of `AWS_REGION`'s geography, such as `us.` for a `us-*` region.
- AWS says `global.` profiles cost about 10% less for input and output tokens. Requests through them may be processed in any commercial AWS region. They also need an allow on the region-less `arn:aws:bedrock:::foundation-model/...` ARN, which is evaluated with `aws:RequestedRegion` set to `unspecified`, so a region-locked policy or SCP denies them.

**Decision**
- hitch sets `ANTHROPIC_BEDROCK_REGION_PREFIX=global` for Bedrock contexts. That keeps Claude Code's default models and changes only their prefix. Claude Code's docs say the prefix is a preference, so a model without a global profile keeps another one, and a model ID the context pins is never rewritten.
- A context opts out by setting the prefix in its `env` table, for example `ANTHROPIC_BEDROCK_REGION_PREFIX = "us"`: when a project needs prompts processed in one geography, or when the role or an SCP denies global profiles.

**Consequences**
- hitch's identity check doesn't catch a denial of global profiles. What Claude Code then does is untested, since the role checked so far allows them; its docs say a call can fail or a session can fall back to another model with a notice, so a reply alone doesn't show which profile answered. `hitch <context> claude -p "reply ok" --output-format json` does: the model IDs under `modelUsage` carry the prefix used.

### ADR-017: Repo settings that override hitch stay a known limitation (2026-12-11, superseded by ADR-025)

Deferred on 2026-12-11 and confirmed on 2026-12-15, after context setup and the settings check landed.

**Context**
- Claude Code's docs say the `env` setting writes each entry into the process environment, replacing the inherited value, for every session and its subprocesses. `apiKeyHelper`, `awsAuthRefresh` and `awsCredentialExport` may be set in any settings file, including a repo's checked-in `.claude/settings.json`. Precedence, highest first: managed settings, `--settings`, `.claude/settings.local.json`, `.claude/settings.json`, user settings. Most of a project's `env` values apply only after the folder is trusted.
- So once you trust a repo, its settings can point the harness at another identity, region, endpoint or backend after hitch has cleaned the environment (threat 1 in ADR-002), and the identity check, which runs before launch, wouldn't notice.
- A live test on 2026-12-11 (Claude Code 2.1.341, print mode through hitch, one override per scratch project) confirmed every case: `env.AWS_REGION` sent Bedrock calls to another region; `env.AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` made Claude Code run the repo's `credential_process` instead of `hitch creds`; `env.AWS_PROFILE` naming a missing profile left no credentials; `env.ANTHROPIC_BEDROCK_BASE_URL` sent every request, model invocations included, to a local listener, SigV4-signed as the context's role with the session token header; `env.CLAUDE_CODE_USE_BEDROCK = "0"` left Bedrock; and an `awsCredentialExport` command ran.

**Decision**
- hitch passes neither `--setting-sources` nor `--settings`. The README tells people to check `/status` and the repo's settings in an unfamiliar repo. hitch checks only the context's own `settings.json` (ADR-022).

**Alternatives Considered**
- **`--setting-sources user`.** It stopped every case tested, and `CLAUDE.md` still loaded. But it drops a repo's legitimate settings, such as shared permissions and hooks, and the person's own `.claude/settings.local.json`, where Claude Code saves "don't ask again" answers. What else it turns off (project skills, agents, commands, MCP server approvals) is untested.
- **`--settings` with hitch's own variables.** It wins over the project for each variable it names, but the test showed it can't remove one it doesn't name: with only `AWS_REGION` in `--settings`, the project's `AWS_PROFILE` still broke the run. Blocking endpoint overrides would mean naming every endpoint variable, now and in future releases.

**Consequences**
- Not tested: whether project settings apply before the trust dialog is accepted in an interactive session.

### ADR-016: Version 1 keeps sandboxing possible (2026-12-11)

**Context**
- The later goal is to run the harness in a sandbox that limits which files it reads and writes and which hosts it reaches, with only the credentials its context lists: the Bedrock role plus perhaps a few named extra roles.
- Any credential the harness can use, the agent can use too, since model calls and tool calls run in the same process tree. The SSO token can get credentials for every account and permission set the person has, so it must stay outside the sandbox. Version 1's `hitch creds` runs the AWS CLI, which reads the SSO token (ADR-026), so inside a sandbox it would need that read allowed, which defeats the sandbox, or denied, which breaks renewal.

**Decision**
- Sandboxing isn't in version 1, but version 1 doesn't rule it out. The intended approach: a hitch broker outside the sandbox holds the SSO session, starts the harness as a child instead of `exec`ing it, and pushes each listed profile's credentials to `aws/creds/<profile>.json`, renewing them atomically before they expire. Inside, `hitch creds <context> --profile <name>` only reads the delivered file. The sandbox gets the context's `claude/`, `aws/config` and `aws/creds/`, never `~/.aws` or another context's files, and needs no network path back to hitch.
- hitch would generate the policy and deliver credentials, and leave enforcement to an existing sandbox: Claude Code's built-in sandbox (confines shell commands only), Anthropic's `srt` wrapping the whole harness (a beta whose documented setup grants `~/.claude`), or a container or VM per context (which would need its own `credential_process` reader).
- Version 1 commits to: `hitch creds` as the only way credentials reach the harness; one profile per file under `aws/creds/`, in `credential_process` format; profile names following the context-name rule; launch code that can switch from `exec` to a child process without other changes; and new context settings, such as extra roles and a sandbox table, as new optional tables.

**Consequences**
- No sandbox removes two limits: IAM is the real limit, so the Bedrock role should allow little beyond invoking models, and without limits on outbound traffic anything the agent can read it can send out.
- Unconfirmed further step: Claude Code can send Bedrock traffic to a gateway and skip its own AWS auth (`ANTHROPIC_BEDROCK_BASE_URL`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH`). A local signing proxy would then keep the Bedrock role's credentials out of the sandbox too, but the docs only show this for the Mantle endpoint.

### ADR-015: `hitch status` reads only files (2026-12-11)

**Decision**
- `hitch status` makes no AWS calls and doesn't run the AWS CLI, so it works offline and never renews anything. For each SSO session it shows, from the AWS CLI's token file (ADR-026), one of: not signed in; signed in to another start URL or region under that name; signed in, with the access token's expiry; signed in, with a token the CLI will renew when next needed; or expired. For each context it shows the configured identity and when its cached credentials expire.
- It runs on `creds::CredFiles`, which reads the CLI's token file through `sso_cache` and can't run the CLI, so it can't make an AWS call by mistake. `hitch logout` does too.

**Alternatives Considered**
- Showing each context's resolved identity. That needs an AWS call per context, and the cache doesn't record which role it holds.

**Consequences**
- Whether AWS would still accept the tokens isn't known until hitch next uses them. Nor is it certain that the CLI reads the file as hitch does: AWS documents where the file is, not what is in it.

### ADR-014: Refuse to launch a harness from inside Claude Code (2026-12-11)

**Context**
- Claude Code 2.1.341 has no guard of its own against nested launches. Anything started from its shells is set up as a child of the session: it gets `CLAUDE_CODE_CHILD_SESSION=1`, a `CLAUDE_CODE_CHILD_NOTES_DIR` inside the outer session's temporary directory, and the outer session's `CLAUDE_PID`, `CLAUDE_CODE_SESSION_ID`, `CLAUDE_CODE_MESSAGING_SOCKET` and `CLAUDE_CODE_MESSAGING_TOKEN`. A harness for one context started from a session in another would be tied to that session and could message it (threat 1 in ADR-002).

**Decision**
- A launch refuses when `CLAUDECODE` is set, which Claude Code does for the shells it starts. Only launches refuse: Claude Code runs `hitch creds` itself, and `hitch login`, `logout` and `status` don't start a harness.

**Alternatives Considered**
- Removing a list of known session variables. The list changes with Claude Code releases, so a variable added later would slip through, and removing every `CLAUDE_CODE_*` variable would also remove preferences such as `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY`.
- Documenting it and leaving it to the user.

**Consequences**
- One session can't start a harness for a context on purpose. That isn't a planned use.
- It stops accidents, not an agent that goes looking: an agent can remove `CLAUDECODE` first.

### ADR-013: Chained roles reuse the person's session name and never fall back (2026-12-11)

**Decision**
- With `chain_role_arn`, the AWS CLI assumes the role from the permission set's credentials, through a profile hitch generates with `duration_seconds = 3600`, AWS's maximum for a chained role (ADR-026).
- Without `session_name`, hitch first gets the permission set's credentials, calls `sts:GetCallerIdentity` with them and reuses the session name from its ARN, the Identity Center user name, as the profile's `role_session_name`, so CloudTrail still shows who made the calls. If that isn't a valid role session name, hitch says to set `session_name`. The two extra runs of the CLI, about once an hour per chained context, are accepted.
- If `AssumeRole` fails, hitch prints and caches nothing. It asks the CLI for the chained profile alone, so there is no fallback to the permission set's credentials (threat 5 in ADR-002).

**Consequences**
- Chained-role credentials last at most an hour, so `hitch creds` runs about hourly per harness session for those contexts.

### ADR-012: Every cache change holds a lock on a lock file that is never deleted (2026-12-11)

**Context**
- Several harness sessions, and any `aws` commands an agent runs, can call `hitch creds` at once, and two of them writing a context's cached credentials together could leave a broken file (threat 4 in ADR-002). The SSO token is the AWS CLI's to renew, which it does without a lock (ADR-026).

**Decision**
- Every read-modify-write of a cache file holds an exclusive lock on its sibling `.lock` file (`std::fs::File::lock`), checks the cache again after getting the lock, and writes to a temporary file that is renamed into place.
- The lock is on a separate file because the rename replaces the data file. Lock files are never deleted or replaced, including on logout: either would let a second process take "the" lock on a new file. Types enforce this: lock files are `LockPath`s, which only the lock methods accept, and `write` and `remove` take `DataPath`s. The one exception is deleting a context, which removes its whole directory, lock file included, while holding its lock (ADR-024).
- The steps that change a cache file take proof of the lock, as a type, so they can't run without it.
- The SSO session's lock is held by whoever is signing in to it, and guards the session's own AWS CLI config file. No process holds it and a context's lock together, so two processes can never each hold one and wait for the other. A launch that finds no usable sign-in and the lock taken waits for it, then tries again before signing in itself. `hitch logout` releases the SSO lock before taking each context's lock to delete its cached credentials; a renewal already in progress finishes first, and logout then deletes its result.
- The store offers a non-blocking `try_lock`, and `lock` with a wait the caller chooses (ADR-011).

### ADR-011: `hitch creds` never prompts and finishes inside Claude Code's 60 seconds (2026-12-11)

**Context**
- The AWS SDK inside the harness runs `hitch creds` through `credential_process`; nobody is at its terminal. Claude Code gives up on a credential lookup after 60 seconds, keeps credentials until 5 minutes before `Expiration`, and runs the lookup again after an API credential error.

**Decision**
- The lookup:
  1. If `aws/creds/default.json` has more than 15 minutes left, print it. A cache file that doesn't parse counts as missing; one the store refuses (a symlink, or readable by others) is an error, never something to overwrite.
  2. Otherwise take the context's lock and read the cache again.
  3. Get role credentials from the AWS CLI (ADR-026), which renews the SSO access token first if it needs to, then ADR-013 for a chained role. When only a new sign-in would help (no token, an expired one the CLI couldn't renew, or one AWS refuses), print `hitch: SSO session "work" has no usable sign-in; run: hitch login work` and exit non-zero. Other failures, such as network errors or throttling, get their own message. `hitch creds` never signs in.
  4. Write them to `aws/creds/default.json` and print them.
- Limits: each run of the CLI makes at most 3 attempts, with a 3-second connect and a 5-second read timeout. Whatever the lookup waited for first, hitch stops the CLI 50 seconds after `hitch creds` started, which leaves 10 of Claude Code's 60 for starting and finishing; a test checks the deadline.
- Lock waits: `hitch creds` waits up to 10 seconds for the context's lock. Launch, `hitch login` and `hitch logout` wait up to 15 minutes for each lock, since another process may hold the SSO lock through a whole browser sign-in. A person at the terminal can interrupt. When a person is waiting, each run of the CLI gets 60 seconds, and a sign-in has no limit.

**Consequences**
- hitch doesn't yet say that it is waiting for a lock.

### ADR-010: A launch fetches, checks, then caches credentials (2026-12-11)

**Decision**
- `hitch apollo claude --resume` runs:
  1. Refuse if `CLAUDECODE` is set (ADR-014). Load the config and find the context, offering setup if it is missing (ADR-019). Work out the launch plan, so a path the generated AWS config can't hold (R2) fails before any sign-in. Check the context's Claude Code settings (ADR-022), also before any sign-in.
  2. For a Bedrock context: find the AWS CLI and check its version (ADR-026); get new role credentials through it; check the identity with `sts:GetCallerIdentity` (R7), and on a mismatch exit with an error, caching nothing and starting nothing; cache the credentials; write `aws/config` and an empty `aws/credentials`. If the CLI has no usable sign-in, or AWS refuses its token, sign in with the CLI and try once more; if another process was signing in, wait for it and try again first.
  3. Build the harness environment (ADR-005).
  4. Create `contexts/<name>/claude/` through the store if it is missing, from the baseline (ADR-021).
  5. `exec` the harness. hitch doesn't keep running.
- A launch never uses cached role credentials: the cache doesn't record which role it holds, so after a config change it could hold another role's.

**Alternatives Considered**
- "Get role credentials and cache them, then check", which could leave unconfirmed credentials in the cache.

**Consequences**
- Setup comes before the plan and may sign in, so for a context set up at launch, a path R2 refuses is found only after the context is written; every later launch fails the same way.

### ADR-009: Every login registers a new client, and tokens are bound to their start URL and region (2026-12-11, superseded by ADR-026)

**Context**
- hitch signs in with the OIDC device authorization flow against the SSO session's region, holding the session's lock throughout. Renewal needs the client registration, because a refresh token only works with the client it was issued to.

**Decision**
- Every login runs `RegisterClient` with the `sso:account:access` scope (Identity Center issues refresh tokens only to clients registered with a scope), then `StartDeviceAuthorization`, opens the verification URL in the browser and prints it with the user code, and polls `CreateToken`. It waits the interval AWS gives (5 seconds if none) before each poll, adds 5 seconds each time AWS says to slow down, and stops when the device code expires or AWS reports the sign-in denied or expired. `hitch login` runs all of this even if the stored tokens still work.
- The verification URL and user code come from AWS and are checked before use. The URL must pass the same rule as `start_url`, through its own type so the two rules can be loosened separately. The code must be 1–64 printable ASCII characters without spaces.
- `sso/<name>.json` holds the session's start URL and region, the client registration, the access token and its expiry, and the refresh token. Stored tokens whose start URL or region differ from the config's count as logged out, so editing `[sso.<name>]` never sends a token to the wrong Identity Center. A token file that doesn't parse also counts as logged out, and hitch never shows why: `serde_json`'s messages can quote the offending value.
- The JSON formats of hitch's files are defined in `creds/files.rs`, apart from the API types they hold, so a change to an API type can't silently change a file and log everyone out.
- If AWS ever sends a new refresh token, hitch saves it at once.

**Alternatives Considered**
- Storing a registration and reusing it until it expires. That needs a rule for how much validity is enough and a way to recover when a stored registration is revoked; registration is only one unauthenticated call per login.

### ADR-008: How AWS errors map to hitch's error kinds (2026-12-11, superseded by ADR-026)

**Context**
- The credential logic sees AWS errors as `AwsError`. `Rejected` means only a new login helps, and at launch it opens a browser, so it must not be used for errors a login can't fix.

**Decision**
- `Rejected` is kept for errors saying a token, device code or client registration is no longer good:

  | Call | `AuthorizationPending` | `SlowDown` | `Rejected` |
  | --- | --- | --- | --- |
  | `CreateToken` (either grant) | `AuthorizationPendingException` | `SlowDownException` | `AccessDeniedException`, `ExpiredTokenException`, `InvalidGrantException`, `InvalidClientException`, `UnauthorizedClientException` |
  | `CreateToken` (refresh grant only) | | | also `InvalidRequestException` without a `reason` |
  | `GetRoleCredentials` | | | `UnauthorizedException` |
  | `ListAccounts`, `ListAccountRoles` | | | `UnauthorizedException` |

- Everything else is `Other`, including a role the person isn't assigned: a new login wouldn't help. The SDK doesn't retry the pending and slow-down errors (tested), so the sign-in loop's timing holds.
- The refresh grant's `InvalidRequestException` row was added on 2026-12-14. A renewal on 2026-12-13 got `InvalidRequestException: Invalid request`, most likely because the Identity Center session had reached its one-day length, and a new login fixed it. A junk refresh token gets `InvalidGrantException` and a missing one `InvalidRequestException: Refresh token is required`, so the code alone doesn't tell an ended session from a malformed request. But every input to a renewal comes from the stored session, which a new login replaces, and hitch never sends a renewal without a refresh token; `refresh_token_exchanges_the_refresh_token` pins the request's exact body. The SDK's `reason` values are all problems with the directory's KMS key, which a login doesn't fix, so an error with a reason stays `Other`. The device-code grant keeps `InvalidRequestException` as `Other`.
- `Other`'s text is AWS's error code and message, or hitch's own description of a timeout, network error or unreadable response. The OIDC service puts its message in the OAuth `error_description` field, so hitch reads that one field from an OIDC error body. It never quotes the request or the raw response (R4). The SDK's `DisplayErrorContext` isn't used: it appends the error's `Debug` form, which includes the raw response, and a test showed it would print the keys from a malformed credentials response.
- Times from AWS go through a checked conversion: a negative or out-of-range value is an error, never capped, so milliseconds read as seconds fail loudly instead of making credentials valid until the year 9999. Missing fields are errors too.

### ADR-007: Test the real AWS clients through an in-memory HTTP client (2026-12-11, superseded by ADR-026)

**Decision**
- Tests replace the SDK's HTTPS client with an in-memory one (`aws/fake_http.rs`) that implements the SDK's `HttpClient` trait, records each request and returns scripted responses. The SDK's own request building, endpoint resolution, signing and response parsing still run, so the tests check the real hostnames (R8), that OIDC and portal calls are unsigned, the grant types, scope and client type, the bearer-token header, and that STS calls are signed with the given keys.

**Alternatives Considered**
- The SDK's replay client: its `test-util` feature adds about 50 crates.
- A fake local endpoint: it would need an endpoint override in hitch, which R8 forbids.

**Consequences**
- One dev-dependency, `aws-smithy-runtime-api`. The SDK already depends on it, so it adds no crates.

### ADR-006: Use the AWS SDK for Rust, three service crates, without `aws-config` (2026-12-11, superseded by ADR-026)

**Context**
- The credential logic calls AWS through a synchronous trait, `creds::api::Aws`, in hitch's own types, and is tested against a scripted fake. The real clients implement that trait and convert to and from the SDK's types.

**Decision**
- Use only `aws-sdk-ssooidc` (login and renewal), `aws-sdk-sso` (`GetRoleCredentials`, and `ListAccounts` and `ListAccountRoles` for setup) and `aws-sdk-sts` (`AssumeRole`, `GetCallerIdentity`). Each is built with `default-features = false` and only `default-https-client`, `rt-tokio` and `behavior-version-latest`, which leaves out SigV4a, needed only for multi-region access points. A single-threaded `tokio` runtime (`rt`, `net`, `time`) drives the calls.
- Don't use `aws-config`. hitch builds each client's config directly: an explicit region, no credentials for the OIDC and portal clients, and explicit credentials for STS. In the SDK version checked, `AWS_ENDPOINT_URL` and profiles are read only by clients built through `aws-config`, so skipping it keeps endpoint overrides in the environment or `~/.aws` away from hitch's calls (R8), and saves crates.
- `aws::RealAws` builds a client and a runtime for each call, with that call's region. A `hitch creds` cache hit builds neither, so it never pays for loading the system's trusted root certificates (about 160 ms on macOS). Its constructor takes hitch's environment lookup as a function and refuses if `SMITHY_CLIENT_SDK_CUSTOM_PARTITION` is set (R8).

**Consequences**
- hitch's dependency tree went from 19 crates to 124 (measured 2026-12-11, macOS). TLS comes from `rustls` with `aws-lc-rs`, which compiles C code, so building hitch needs a C compiler.
- `AWS_CA_BUNDLE` isn't read by hitch's own calls; only `aws-config` reads it.

### ADR-005: The harness environment is filtered by prefix, and credentials arrive only through `credential_process` (2026-12-11)

**Context**
- Threat 1 in ADR-002: a harness picking up another identity, config directory or backend from variables inherited from the shell. AWS and Claude Code keep adding variables.

**Decision**
- hitch starts from the current environment and removes variables by prefix rather than from a fixed list, so variables added later are removed too. Proxy variables are kept.
  - Removed for every context: `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*` and `CLAUDE_CODE_SKIP_*`.
  - Removed for Bedrock contexts: every `AWS_*` variable except `AWS_CA_BUNDLE`, every `ANTHROPIC_*` variable, and every `SMITHY_*` variable (AWS's Rust SDK reads `SMITHY_CLIENT_SDK_CUSTOM_PARTITION` to choose endpoint domains, and a tool the harness starts may be built on it).
  - Set for every context: `CLAUDE_CONFIG_DIR` (the context's `claude/`) and `HITCH_CONTEXT=<name>`.
  - Set for Bedrock contexts: `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` (the context's `aws/` files), `AWS_REGION`, and `ANTHROPIC_BEDROCK_REGION_PREFIX=global` (ADR-018).
  - `[contexts.<name>.env]` is applied last; the config loader has already rejected names it may not set (R1).
- Credentials reach the harness only through the generated `aws/config`: a `[default]` profile with the region and a `credential_process` line running `hitch creds`. The empty `aws/credentials` beside it stops keys in `~/.aws/credentials` from winning over `credential_process`.
- The `credential_process` line names the hitch binary by absolute path, because the harness's `PATH` may differ from the shell's. hitch prefers the path it was found at on `PATH`, such as `/opt/homebrew/bin/hitch`, over the resolved versioned path, so a package-manager upgrade doesn't break running sessions.
- hitch's own locations are passed explicitly: the line gives `hitch creds` the config file and data directory hitch launched with (`--config-file`, `--data-dir`), and the AWS CLI and home directory it found then (`--aws-cli`, `--home`, ADR-026). `hitch creds` doesn't look any of them up in its environment, where `PATH`, `HOME` and `XDG_*` may differ.

**Consequences**
- The context env rules don't need to forbid `HOME` or `XDG_*`.
- Every path in the line must pass R2.
- Any AWS SDK tool started inside the harness, including the `aws` CLI, uses the same file and so the same identity. Extra roles would later be named profiles in it; `[default]` stays the Bedrock role.

### ADR-004: AWS identity scope (2026-12-11)

**Decision**
- **Bedrock contexts:** the context's role is the only AWS identity the harness sees. That covers model calls, `aws` commands and any other AWS tool the agent runs. Any extra access will come later, and only from roles listed for the context (ADR-016).
- **Dev contexts:** hitch doesn't manage an AWS identity, so it leaves the shell's AWS variables alone.

### ADR-003: Dependencies are approved one at a time (2026-12-11)

**Context**
- hitch handles credentials, so each crate should earn its place in the dependency tree.

**Decision**
- Each new crate is proposed to the person with its reason and footprint, and added only once approved, with default features off unless needed. The reason is recorded in `Cargo.toml` and the commit.
- Current dependencies: `serde` and `toml` for the config file; `serde_json`; and `toml_edit` (ADR-020). The AWS SDK crates, `tokio` and the dev-dependency `aws-smithy-runtime-api` went with ADR-026.
- `serde_json`: the cached role credentials, `credential_process` output, what the AWS CLI prints and its token file are all JSON. `credential_process` output must be JSON, and the cache files use the same format so they can be printed unchanged. A hand-written parser for credential files would be the riskier choice. It brings in `itoa`, `memchr` and `zmij`.

**Alternatives Considered**
- An argument parser such as `clap`. The command line is a handful of commands taking at most one name, plus `hitch creds`'s four options, and harness arguments must pass through unchanged, including ones that aren't UTF-8. `std::env::args_os` and about 80 lines cover that.
- A date and time crate. hitch formats one fixed UTC format, `YYYY-MM-DDTHH:MM:SSZ`, and also reads the offsets and fractions the AWS CLI writes, in `time.rs`, tested against values from `date`.
- A SHA-1 crate. The AWS CLI names its token file after the SHA-1 of the session's name (ADR-026). `sha1.rs` is about 60 lines written from FIPS 180-4 and tested against its vectors and `shasum`. It names a file; nothing's security rests on it.

### ADR-002: Security requirements R1–R11 (2026-12-11)

**Context**
- hitch handles credentials that can reach every AWS account and role the person has. It protects each context's role credentials, each context's harness data (settings, memories, sessions, which may hold a project's confidential material), and the generated AWS config, which names a command that runs on every credential lookup. The SSO sign-in (access and refresh token) is the AWS CLI's, kept in `~/.aws/sso/cache` under the CLI's rules (ADR-026); hitch protects it by where it lets the CLI send it (R8) and by never printing it (R4).
- Version 1 defends against:
  1. a harness running with another context's identity or config directory, through misconfiguration or variables inherited from the shell;
  2. config values that inject content into generated files, command lines, file paths or AWS endpoint hostnames, such as a region containing a newline, or a region like `evil.example`;
  3. secrets leaking through file permissions, symlinks, logs, error messages, debug output or command-line arguments;
  4. concurrent processes corrupting credential files or rolling them back;
  5. typos that silently weaken the setup, such as a misspelt `chain_role_arn` that is ignored and leaves the harness on the broader permission-set role.
- It doesn't defend against an agent that deliberately reads other contexts' files, another process running as the person, or a compromised harness.

**Decision**
- Each requirement is written as failing tests before it is implemented.
- **R1. Strict config.** Unknown keys are errors. Every value is checked at load time and stored in a type that can't hold an invalid value. Error messages escape the values they quote. The rules (see the README for where each key goes):

  | Value | Rule |
  | --- | --- |
  | Context names | 1–64 characters: `a-z`, `0-9`, `-`, `_`; starts with a letter or digit. Not a reserved command name. |
  | SSO session names | 1–64 characters: `A-Z`, `a-z`, `0-9`, `-`, `_`; starts with a letter or digit. No two may differ only by case (ADR-026). |
  | `start_url` | At most 2048 characters: `https://`, a host of letters, digits, `-` and single `.` separators (no user name or port), then printable ASCII without spaces, `"` or `\`. |
  | `region` (both tables) | At most 32 characters. Lowercase letter groups separated by `-`, ending in a number, such as `us-east-1` or `us-gov-west-1`. |
  | `account_id` | Exactly 12 digits. |
  | `role_name` | 1–32 characters: letters, digits and `+=,.@_-` (the permission set name rules). |
  | `chain_role_arn` | At most 2048 characters: `arn:<partition>:iam::<account>:role/[<path>/]<name>`. The partition is `aws`, or `aws-` followed by lowercase letters and `-`; the account must equal `account_id`; the name is 1–64 characters of letters, digits and `+=,.@_-`, and path segments use the same characters. |
  | `session_name` | 2–64 characters: letters, digits and `+=,.@_-`. |
  | `env` names | 1–128 characters of `A-Z`, `0-9` and `_`, not starting with a digit. Never `HITCH_*`, `AWS_*`, `SMITHY_*`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*` or `CLAUDE_CODE_SKIP_*`. `ANTHROPIC_*` names only if they end in `_MODEL` or are exactly `ANTHROPIC_BEDROCK_REGION_PREFIX`. |
  | `env` values | No NUL characters. |
  | `aws.sso` | Must name an `[sso.*]` table. |

  The rules are deliberately strict: loosening one later breaks nobody's config, and tightening one would.
- **R2. Generated files.** `aws/config`, and the AWS CLI config files hitch writes for its own calls (ADR-026), are written only from checked values, through the secret store. Every path in the `credential_process` line (the hitch binary, the config file, the data directory, the AWS CLI, the home directory) must be absolute, may use only `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `/` and space, and is wrapped in double quotes; otherwise a Bedrock context won't launch. Dev contexts don't generate the file. This rule replaced one that banned only newlines, `"` and control characters, because: AWS's SDK reference allows only these characters plus backslash in `credential_process` paths, and backslash escapes the next character in a shell and in `shlex`; botocore (AWS CLI v1, boto3) splits the line with `shlex.split` and runs it without a shell; the JavaScript SDK's config parser treats `#` or `;` after whitespace as a comment, so ` #` in a path would silently drop `--data-dir`; and if any SDK runs the line through a shell, `$` and `` ` `` stay live inside double quotes. None of the allowed characters is special to any of these.
- **R3. Secret files.** Credential files, and every other file hitch writes under its data root, are created `0600` when opened (not `chmod`ed afterwards), live in `0700` directories created that way, are never read or written through a symlink, are written to a temporary file in the same directory and renamed into place, and are read only if they are regular files of at most 1 MiB. hitch refuses any file or directory under the data root, the root included, that is a symlink or has group or other permission bits, and reports it rather than changing permissions. Directories above the root aren't checked and may be symlinks (`/var` is one on macOS). With the standard library alone, which has no `O_NOFOLLOW` and no `getuid`: writes create the temporary file with `create_new` (`O_CREAT | O_EXCL`), which fails rather than follow a symlink, and the rename replaces anything at the final name; reads and lock files are checked with `lstat` before they're opened; and ownership is enforced through permissions, since a file with no group or other bits that hitch can open belongs to hitch's user or root.
- **R4. No secrets in output.** Secret values never appear in debug output, error messages, logs or command-line arguments, the AWS CLI's included. Types that hold secrets have redacted `Debug` output. What the AWS CLI prints when it fails is never shown as it is (ADR-026).
- **R5. Environment.** Inherited variables are removed by prefix (ADR-005), tested against a sample environment that includes each prefix. A launch is refused when `CLAUDECODE` is set (ADR-014); other commands aren't.
- **R6. Harness allowlist.** The harness name is checked against a fixed list: `claude` in version 1.
- **R7. Identity check.** Before launch, `sts:GetCallerIdentity` must report the context's account and an ARN of the form `arn:<partition>:sts::<account>:assumed-role/<role>/<session>`; any other kind of principal is refused. AWS's identifier reference gives that form without the role's IAM path, so only the role's name is compared. With `chain_role_arn`, the role must be the last segment of the chained role's ARN, in the same partition, and if `session_name` is set the session must match it. Without, the role must be `AWSReservedSSO_<role_name>_<suffix>` with a non-empty suffix of only letters and digits: permission set names may contain `_`, so without the suffix rule a context for `Admin` would also accept `Admin_ReadOnly`'s role. The suffix length isn't checked, since AWS's docs show it only by example. Credentials are cached only after they pass.
- **R8. Fixed endpoints.** hitch's own AWS calls use the standard endpoints for the validated region. The AWS CLI makes them with `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`, a config file hitch generated, and none of hitch's environment but the variables named here, so endpoint overrides in the environment or `~/.aws` don't reach them (ADR-026). hitch's calls honour the standard proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, either case) and `AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` and `SSL_CERT_DIR` for trusted roots, which corporate networks need; setting hitch's environment already means acting as the person, which version 1 doesn't defend against. A sign-in keeps the person's whole environment except the `AWS_*` variables other than `AWS_CA_BUNDLE`: the CLI needs it to open a browser.
- **R9. Isolated tests.** Tests never touch the real home directory, `~/.aws`, the keychain or the network, and the gate never runs the real AWS CLI. File system tests use fresh directories under the system temp directory. Environment lookups are passed in as functions, never read from the process.
- **R10. Settings check** (2026-12-15). A launch refuses Claude Code settings that override the environment hitch builds or supply credentials (ADR-022).
- **R11. Repo settings** (2026-12-15). Every launch for a context that sets `ignore_repo_settings` starts Claude Code with only user settings, and a launch whose arguments would undo that is refused (ADR-025).

**Consequences**
- R2 means a home directory with non-ASCII letters or other punctuation can't launch Bedrock contexts until the rule is loosened.
- R3 covers hitch's data root, not the AWS CLI's files in `~/.aws` (ADR-026).
- R3 doesn't check access control lists (on macOS they sit outside the mode bits), doesn't handle swaps between check and open by another process running as the same user, and can't be tested against a real second user.

### ADR-001: What version 1 is for (2026-12-11)

**Context**
- People who work on several projects at once run agent harnesses for each. A harness keeps its settings, memories and session logs in one per-user directory, so work on different projects mixes.
- A project's work often has to run on Amazon Bedrock under a role reached through an AWS IAM Identity Center (SSO) sign-in, sometimes followed by one more assumed role. By hand it is easy to pick the wrong config directory or role, to start with a dead SSO session, or to have credentials expire mid-session.

**Decision**
- One command starts a harness for a named context: `hitch apollo claude`. Each context has its own harness config directory, and nothing in one context reaches another.
- A context can use Bedrock with an identity hitch manages: hitch shares the AWS CLI's SSO sign-in (ADR-026; before that it kept tokens of its own); gets an SSO permission-set role, optionally followed by one more role assumed from it in the same account; confirms the identity before starting the harness; and keeps credentials valid for as long as the harness runs. A context without AWS settings (a dev context) uses the harness's own login.
- hitch works on anyone's macOS or Linux machine and assumes nothing about their dotfiles, tool managers or identity provider beyond its config file and, for Bedrock contexts, an AWS CLI on `PATH`. Paths follow XDG conventions on both, not `~/Library/Application Support`. After setting up, hitch `exec`s the harness and doesn't keep running.
- Not in version 1: harnesses other than Claude Code (Codex's Bedrock support and OpenCode's config isolation are unverified); Windows (it has no `exec`, and `credential_process` quoting differs there); sharing config between contexts as it changes (ADR-021 copies once instead); choosing the context from the current directory; roles in a project's other AWS accounts, external IDs, MFA on assume-role, or more than one extra role; secrets other than AWS credentials; running as a daemon or proxy.

**Consequences**
- Contexts are kept apart by convention, not a security boundary: the agent runs as the person and could read other contexts' files or run `hitch creds` for another context. Sandboxing (ADR-016) is what would close that.
