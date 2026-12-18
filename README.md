# hitch

Start your AI coding agent with the right workspace and the right AWS identity for the work you're doing.

If you use an agent on several projects, or on any other work you want kept separate, each one should get its own agent settings, memories and session logs. Some projects also have to run on Amazon Bedrock under a specific AWS role. hitch handles both:

```sh
hitch apollo claude    # Claude Code with the Apollo project's own config dir, on Bedrock as its role
hitch dev claude       # Claude Code with its own config dir and your normal login
```

> **Status:** early development. All of version 1's commands exist and are tested, and hitch has run Claude Code on Bedrock in live trials. The decisions behind it are in [docs/project_notes/decisions.md](docs/project_notes/decisions.md).

## What it does

- **Keeps contexts apart.** Each context has its own harness config directory, so settings, memories and session history stay separate. Nothing in one context reaches another; a new context can start from a copy of your [baseline](#a-baseline-for-new-contexts). This prevents accidental mixing; it isn't a security boundary (see [known limitations](#known-limitations)).
- **Manages the AWS identity.** For Bedrock contexts, hitch:
  - shares the AWS CLI's IAM Identity Center (SSO) sign-in, so one browser sign-in covers hitch, `aws` and everything else that uses it;
  - gets the context's role (a permission set, optionally followed by one more role in the same account);
  - checks it is the identity you expect before starting the agent;
  - keeps the credentials fresh for as long as the agent runs.
- **Gets out of the way.** After setting up the environment, hitch replaces itself with the agent process. There's no daemon.

Version 1 supports Claude Code on macOS and Linux.

## Installing

From a checkout, with the Rust toolchain that `rust-toolchain.toml` pins (rustup or mise installs it):

```sh
make install    # builds hitch and puts it in ~/.cargo/bin
make build      # only builds it, into target/release/hitch
```

Keep `~/.cargo/bin` on your `PATH`. After pulling changes, run `make install` again: running sessions renew their credentials with the installed binary, so they switch to the new one.

Bedrock contexts also need the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), version 2.13.0 or later, on your `PATH`: hitch runs it to sign in and to get credentials. hitch gives it a config file of its own, so nothing in your `~/.aws/config` affects hitch, and hitch never changes it.

## Configuration

`~/.config/hitch/config.toml` (or `$XDG_CONFIG_HOME/hitch/config.toml`):

```toml
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.dev]
```

Unknown keys are errors, and every value is checked when the config is loaded.

### `[sso.<name>]`

| Key | Required | Meaning |
| --- | --- | --- |
| `start_url` | yes | Identity Center start URL. |
| `region` | yes | Region of the Identity Center instance. |

Every context that names an SSO session shares it, so one browser sign-in covers all of them.

The sign-in is the AWS CLI's, which keeps one per session name. If `~/.aws/config` has an `[sso-session <name>]` for the same start URL, use its name here and the two share a sign-in: `aws sso login --sso-session <name>` signs hitch in, and `hitch login <name>` signs the AWS CLI in. If the same name is a different start URL or region there, hitch refuses to use or replace that sign-in; give the table another name.

An SSO session name is 1–64 characters long. It may contain only letters, digits, `-` and `_`, and must start with a letter or digit. Capitals count: `Work` and `work` are different sign-ins to the AWS CLI, so write the name as `~/.aws/config` does. Two tables whose names differ only by case are refused.

### `[contexts.<name>]`

A context name is 1–64 characters long. It may contain only lowercase letters, digits, `-` and `_`, and must start with a letter or digit. It must not be a hitch command name, including names reserved for future commands: `context`, `creds`, `env`, `help`, `init`, `login`, `logout`, `sso`, `status`, `version`.

**`[contexts.<name>.aws]`** is optional. If it's present, the context uses Bedrock.

| Key | Required | Meaning |
| --- | --- | --- |
| `sso` | yes | Name of an `[sso.*]` table. |
| `account_id` | yes | AWS account that holds the role(s). |
| `role_name` | yes | Name of the permission set to use. |
| `chain_role_arn` | no | A role to assume from the permission-set role. Must be in `account_id`. It is the only identity the agent gets, so it needs Bedrock permissions of its own. |
| `region` | yes | Region for Bedrock and other AWS calls. |
| `session_name` | no | Session name for the chained role. By default hitch reuses the permission-set role's session name (your Identity Center user name), so CloudTrail still shows that you made the calls. |

**`[contexts.<name>.env]`** is optional. It sets extra environment variables for the agent, such as `ANTHROPIC_MODEL`. It may not set variables that choose an identity, credentials, an endpoint or a config location: `HITCH_*`, `AWS_*`, `SMITHY_*`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*`, `CLAUDE_CODE_SKIP_*`, or `ANTHROPIC_*` names other than those ending in `_MODEL` and `ANTHROPIC_BEDROCK_REGION_PREFIX`.

**`ignore_repo_settings`** is optional, and off unless set to `true`. Set it for a context whose code you don't trust: see [ignoring a repo's settings](#ignoring-a-repos-settings).

### Inference profiles

hitch doesn't choose the Bedrock model, but in Bedrock contexts it sets `ANTHROPIC_BEDROCK_REGION_PREFIX=global`, so Claude Code's default models go through Bedrock's global inference profiles. AWS says these cost about 10% less, but prompts sent through them may be processed in any commercial AWS region. They also need IAM permission on the region-less foundation-model ARN, which a region-locked policy or SCP denies, and hitch's identity check doesn't catch that.

If prompts must stay in one geography, or the role can't use global profiles, set the prefix in the context's env table, such as `ANTHROPIC_BEDROCK_REGION_PREFIX = "us"`. A model you pin with `ANTHROPIC_MODEL` is used as written.

### Ignoring a repo's settings

A repo's own Claude Code settings can [override hitch](#known-limitations) and add hooks that run commands. For a context whose code you don't trust, set:

```toml
[contexts.apollo]
ignore_repo_settings = true
```

hitch then starts Claude Code with `--setting-sources user`. Claude Code loads the context's own settings and `CLAUDE.md`, and leaves out the repo's: `.claude/settings.json` and `.claude/settings.local.json` with their `env`, hooks and permissions, `CLAUDE.md` and `CLAUDE.local.md`, the skills, agents and commands in `.claude/`, and the MCP servers in `.mcp.json`. Background sessions and sessions started from agent view keep the setting too (from Claude Code 2.1.281).

- Claude Code saves "don't ask again" answers in the repo's `.claude/settings.local.json`, which this context doesn't read back, so it asks again in the next session. Rules in the context's own `settings.json` still apply.
- hitch refuses a launch that passes its own `--setting-sources`, since Claude Code would use that one instead, or a `--` after `attach`, `daemon`, `kill`, `logs`, `respawn`, `rm` or `stop`.
- `hitch context add` doesn't ask about it. A `[contexts.apollo]` header may come after `[contexts.apollo.aws]`.

## Commands

| Command | Description |
| --- | --- |
| `hitch <context> <harness> [args...]` | Start the harness (`claude` in version 1) for a context. Any further arguments go to the harness. For a context that doesn't exist, it offers to set one up. |
| `hitch context add <name>` | Set up a new context by answering a few questions, and add it to the config file. |
| `hitch context delete <name>` | Delete a context once you confirm: its tables in the config file, and its directory with its sessions, memories and settings. See [finishing with a context](#finishing-with-a-context). |
| `hitch login [sso]` | Sign in to an SSO session in the browser, with the AWS CLI. |
| `hitch logout [sso]` | Delete the cached credentials of the contexts that use an SSO session. The AWS CLI's sign-in stays; `aws sso logout` ends every sign-in it holds. |
| `hitch status [context]` | Show whether the AWS CLI is signed in to each SSO session, and each context's configured identity and cached credentials. Makes no AWS calls. |
| `hitch help`, `hitch version` | Also `--help`, `-h`, `--version` and `-V`. |

## Using it

Read the [known limitations](#known-limitations) before using hitch for real work. In particular, contexts keep work apart to prevent mix-ups but aren't a security boundary. In a Bedrock context, the context's role is the only AWS identity the agent has.

### Adding a context

1. Run `hitch context add <name>`. It asks for the SSO session, account, permission set, an optional extra role and the region, checks the role's identity, and only then writes the config. Or add a `[contexts.<name>]` table by hand, with an `[aws]` table for Bedrock. Either way, set `region` to a region where the role is allowed to invoke models. To pin the model, set `ANTHROPIC_MODEL` in `[contexts.<name>.env]`. If prompts must stay in one geography, or the role can't invoke global profiles, set `ANTHROPIC_BEDROCK_REGION_PREFIX = "us"` there (see [Inference profiles](#inference-profiles)).
2. Run `hitch status`. It checks the config without calling AWS.
3. Run `hitch <name> claude -p "reply ok" --output-format json`. hitch confirms the role before it starts Claude Code, but not that the role can call models in that region. This does. Check the model IDs under `modelUsage` too: they should start with `global.`, or with the prefix you set. Claude Code may fall back to another model instead of failing.
4. The first interactive launch shows Claude Code's first-run screens. The context's config directory, `~/.local/share/hitch/contexts/<name>/claude/`, starts as a copy of your [baseline](#a-baseline-for-new-contexts), or empty if you have none. Nothing carries over from `~/.claude`.

### A baseline for new contexts

Put what every new context should start with in `~/.config/hitch/claude/`: a `settings.json` with your status line, hooks and preferences, a `CLAUDE.md`, or `skills/`, `agents/` and `commands/` directories. It may be a symlink into a dotfiles repository. hitch copies it into a context's config directory once, at the context's first launch. After that the copy belongs to the context, and changes to the baseline reach only new contexts. Contexts you already have aren't touched; copy files into them by hand.

- Point status line and hook commands at scripts by their path, for example in your dotfiles repository, not at `~/.claude/...`.
- To share a `CLAUDE.md` that stays current, make the baseline's `CLAUDE.md` a single line: `@~/path/to/your/CLAUDE.md`. Claude Code reads it as your user instructions, so the import loads in every context.
- Plugins aren't copied: `enabledPlugins` alone installs nothing, so install them in each context with `/plugin`. Don't put a `plugins/` directory in the baseline.
- The baseline's `settings.json` must pass [the settings check](#the-settings-check) too, since a new context starts with a copy of it.

#### An example baseline

[`examples/`](examples/) holds a starting point, laid out as it goes in `~/.config/hitch/`. From a checkout:

```sh
mkdir -p ~/.config/hitch/claude
cp examples/statusline.sh ~/.config/hitch/
cp examples/claude/settings.json ~/.config/hitch/claude/
```

If you already have a baseline `settings.json`, merge these keys into it instead of copying over it. If you set `XDG_CONFIG_HOME`, copy into `$XDG_CONFIG_HOME/hitch/` instead, and change the path in `statusLine` to match.

[`examples/claude/settings.json`](examples/claude/settings.json) sets:

| Key | Effect |
| --- | --- |
| `statusLine` | Runs `~/.config/hitch/statusline.sh`, by path, so every context runs the same copy. It runs again every 60 seconds to keep the prompt cache countdown current. |
| `env` | Turns off Claude Code's session quality surveys and its error reporting. On Bedrock, error reporting is off by default, but the surveys aren't. |
| `attribution` | Leaves Claude Code's attribution out of commits and pull requests. |
| `autoCompactWindow` | Lets the context fill to 600,000 tokens before Claude Code compacts it. Claude Code caps this at the model's context window. |
| `showThinkingSummaries` | Shows summaries of Claude's thinking instead of a collapsed stub. |

It leaves the permission mode, hooks and plugins at Claude Code's defaults.

[`examples/statusline.sh`](examples/statusline.sh) shows, left to right:

- the hitch context, with `+bedrock` when the session runs on Bedrock;
- the directory and git branch;
- the model and effort level;
- the advisor's model while the [advisor](https://code.claude.com/docs/en/advisor) is on. Claude Code doesn't give a status line the advisor, so the script reads it from the session's transcript, where a change made with `/advisor`, or by resuming a session, shows when you next send a prompt. The advisor isn't available on Bedrock, so it doesn't show there even with `advisorModel` set;
- how full the context is, measured against the auto-compact window;
- how many prompts you've typed;
- how long the prompt cache stays warm;
- your rate limits on a Claude subscription, or, when billed per token as on Bedrock, the session's cost estimated at list prices.

On a narrow terminal it drops the least important segments. It needs `bash`, `jq` and `git`, and uses `rg` if it's installed. Set `NO_COLOR` to turn off its colors.

### The settings check

Every launch, before any sign-in, reads the context's `settings.json` (or, for a new context, the baseline's) and refuses to start the agent if the file overrides what hitch sets up. The error names the file and each key to remove, never a value.

- **Bedrock contexts** may not have an `env` entry that the context's env table couldn't set (see [`[contexts.<name>.env]`](#contextsname)), or any of `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `customHeadersHelper`, `forceLoginMethod`, `forceLoginGatewayUrl` and `gcpAuthRefresh`.
- **Dev contexts** may not have an `env` entry for `HITCH_*`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*` or `CLAUDE_CODE_SKIP_*`.
- The file must be strict JSON, and a regular file of at most 1 MiB. A missing file passes.

It doesn't see changes made while the agent runs (the next launch does), or a repo's own `.claude/settings.json` (see [known limitations](#known-limitations)).

### Day to day

```sh
cd ~/code/apollo
hitch apollo claude            # signs in through the browser only when needed
hitch apollo claude -c         # any further arguments go to claude
hitch apollo claude --bg "…"   # a background session
hitch apollo claude agents     # manage background sessions through hitch: agents, attach, logs, stop
hitch status                   # sign-in state and credential expiry, without calling AWS
```

- **Start hitch from a plain terminal.** It refuses to start a harness from a shell inside a Claude Code session, whose variables would tie the new harness to that session. `hitch status`, `login` and `logout` still work there.
- **In an unfamiliar repo, check `/status`** shows Bedrock and the context's region. A repo's `.claude/settings.json` can override the environment hitch sets, unless the context sets [`ignore_repo_settings`](#ignoring-a-repos-settings).
- **If the AWS sign-in ends during a session,** run `hitch login` in another terminal and retry. `aws sso logout` ends it, for every session at once, and so may signing out of the AWS access portal in the browser that approved the sign-in.
- **After changing a context's config,** stop its background sessions before relying on the change.
- **Before removing an SSO session from the config,** run `hitch logout <name>`. Afterwards hitch can't find its contexts' cached credentials.

### Finishing with a context

1. Stop the context's sessions, background ones included (`hitch <name> claude agents` lists them).
2. Run `hitch context delete <name>`. It shows what it will remove and asks you to confirm. It then removes the context's tables from the config file and deletes `~/.local/share/hitch/contexts/<name>/`, with the context's sessions, memories, settings, AWS files and cached credentials. This can't be undone.

- Comments just above or just after the context's tables go with them, as do comments between two of its tables. Comments that a blank line separates from the context's tables stay.
- If you removed the context's tables by hand, `hitch context delete <name>` still deletes its directory.
- If the directory can't be deleted completely, the error names a hidden directory beside it, such as `contexts/.<name>.<number>.<number>.tmp`, that holds what is left. hitch won't find it again, so delete it by hand.
- The SSO session stays. If no other context uses it, run `hitch logout <sso>`, then remove its `[sso.<name>]` table.
- What hitch doesn't delete: a dev context's Claude login, which Claude Code keeps in the macOS keychain rather than in the context's directory, and `~/.claude/child-logs/`, which Claude Code writes whichever context it runs in.

## Known limitations

- **Contexts are separated by convention, not by a security boundary.** The agent runs as you, so from one context it can read another context's directories, read the AWS CLI's SSO token in `~/.aws/sso/cache`, or run `hitch creds` for another context. hitch prevents accidental mixing, such as the wrong memories or the wrong role. It does not stop an agent that goes looking.
- **A repo's Claude Code settings can override hitch,** unless the context sets [`ignore_repo_settings`](#ignoring-a-repos-settings). Once you trust a folder, its `.claude/settings.json` can change the AWS identity, region, endpoint and backend Claude Code uses; a live test confirmed each. In an unfamiliar repo, check that `/status` shows Bedrock and the context's region, and look for `env`, `awsAuthRefresh`, `awsCredentialExport` and `apiKeyHelper` in its `.claude/settings*.json`. hitch checks only the context's own `settings.json`, at launch.
- **The identity check confirms the role, not what it can do.** A wrong region, a role without Bedrock permissions, or a policy that denies global inference profiles shows up only as Claude Code's errors. Check a new context with `hitch <name> claude -p "reply ok" --output-format json`.
- **hitch's sign-in is the AWS CLI's.** Anything that ends the CLI's sign-in ends hitch's: `aws sso logout`, which signs out of every session, and probably signing out of the AWS access portal in the browser that approved it (seen in one trial, before hitch shared the sign-in). hitch then says to log in again. `hitch logout` doesn't end the sign-in; it deletes only hitch's cached credentials.
- **hitch depends on the AWS CLI you have installed,** and it updates separately from hitch. hitch checks its version at every launch, and reads the CLI's error messages by their wording. If an update rewords one, hitch reports the failure by exit status instead of explaining it, and a launch stops where it would have signed in. `make test-real-aws-cli` checks the installed CLI against what hitch expects.
- hitch can't warn before the Identity Center session ends: the administrator sets its length, and the API doesn't report it. hitch finds out when a renewal fails.
- The SSO token and the credentials the AWS CLI caches are in `0600` files under `~/.aws`, in directories others can list, under the CLI's rules and not in the OS keychain. `hitch logout` doesn't delete the CLI's cached credentials, which expire on their own.
- Each dev context has its own Claude login, so you log in once per context.
- hitch used to keep its own SSO tokens in `~/.local/share/hitch/sso/<name>.json`. It deletes a session's file at that session's next launch, login or logout. If you removed the session from the config first, delete the file by hand: it holds a refresh token.
- `hitch context delete` can't tell whether the context's sessions are still running. Stop them first: a session that renews its credentials during the delete can leave an hour of them in `contexts/<name>/aws/creds/`. Running the delete again removes them.
- A `hitch context add` that fails or is interrupted after signing in leaves the AWS CLI signed in, as any `aws sso login` does.
- hitch refuses to start an agent from a shell inside a Claude Code session, but it looks only at `CLAUDECODE`, so an agent can get around it by removing that variable.
- Background sessions belong to the context's own Claude Code instance. Manage them through hitch (`hitch <context> claude agents`, `attach`, `logs`); a plain `claude agents` won't list them.
- Chained-role credentials last at most an hour, so for those contexts `hitch creds` runs about once an hour per session.
- Bedrock contexts can't launch if the path to hitch, its config file, its data directory, the AWS CLI or your home directory has characters other than letters, digits, space, `-`, `_`, `.` and `/`, such as non-ASCII letters in a home directory. Those paths go into the generated AWS config, which allows only characters every AWS SDK reads the same way.
