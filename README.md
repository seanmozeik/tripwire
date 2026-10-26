# Tripwire

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![runtime: Bun 1.4](https://img.shields.io/badge/runtime-Bun%201.4-f9f1e1.svg)](https://bun.sh)

Tripwire is a configurable hook dispatcher for coding agents. It checks shell and file tool calls before execution. It also scans selected tool output for secrets after execution.

```text
$ tripwire test 'git status'
{
  "continue": true
}
```

## Package support

The main package installs on every platform supported by Bun 1.4. It contains a minified Bun runtime bundle, a separate library bundle, and TypeScript declarations.

```bash
bun install --global @seanmozeik/tripwire
```

On Apple Silicon Macs, npm also installs the optional `@seanmozeik/tripwire-darwin-arm64` package. Tripwire selects its compiled Bun bytecode executable. On Linux, Windows, and Intel Macs, Tripwire runs the portable JavaScript bundle with the installed Bun runtime.

The main package installs two commands:

- `tripwire` runs interactive commands.
- `tripwire-hook` handles agent hook events.

Run `tripwire install <host>` after installation. On Apple Silicon, the installer writes the direct native executable path into agent settings to keep hook startup fast. Other platforms use Bun and the portable bundle. Pi and Oh My Pi use the same runtime selection through their adapter.

Library imports always use `dist/index.js` and `dist/index.d.ts`. They do not load or execute the platform binary.

## Secret scanner requirement

Post-tool scanning requires Betterleaks 1.5.0 or later. Install `betterleaks` on `PATH` before you enable a post-tool hook. The default command is `betterleaks`. You can set another executable path in personal config.

Tripwire runs this command without a shell. Tool output goes on stdin:

```text
betterleaks stdin --report-format json --report-path - --config <generated config>
```

Scanner failures are closed failures. If the executable is missing, times out, exits with an error, or returns malformed JSON, Tripwire sends a post-tool denial to hosts that support one. The error does not include scanned text, secret values, or raw scanner stderr. A timeout message names `secretScanner.timeoutMs`; raise it in personal config (the default is 5000).

Tripwire scans the string content of every tool result: Bash and PowerShell output, Read content, and every other string field of a result (Grep, Glob, Task, MCP text blocks, WebSearch, WebFetch, notebook cells). A string of 16 characters or fewer is skipped. It also scans extra copies of the text when they differ: one with each `Authorization` header after the first on its own line (Betterleaks reports only the first header per curl command), and one with percent-encoding undone. Output larger than 4 MiB is scanned in part: the first 3 MiB and the last 1 MiB. A secret found there is redacted everywhere in the output. The middle is not scanned, and a clean result carries a `secret-scanner-skipped` warning that names the gap. Output larger than 32 MiB is not scanned and gives the same warning. Narrow the output when it may hold credentials.

### Built-in allowlist

Tripwire writes a Betterleaks config once per process into a private temporary directory (mode 0600, atomic rename) and passes it with `--config`. It keeps the full default Betterleaks rule set (`[extend] useDefault = true`) and adds allowlists for shapes that cannot hold a usable credential:

- `generic-password`: a type name after the label (`password: String?`), a password identifier passed as a call argument, and the placeholders `local`, `password`, `changeme`, `pass`, `example`, `test`, and `postgres`. An identifier is `password` itself, or a known prefix plus a password word (`user`, `db`, `new`, `old`, `confirm`, `current`, and a few more) in camelCase or snake_case, with an optional known suffix such as `Confirm` or `_hash`. It holds letters and underscores only. A digit, an unknown prefix, or any other word after the password word is reported.
- `generic-api-key`: Figma file keys in `figma.com` URLs, and in `fileKey`, `file_key`, or `FILE_KEY` fields on a line that also names `figma`; 24, 32, 40, and 64 character hex hashes under the keys `sha1`, `sha256`, `sha512`, `hash`, `digest`, `etag`, `checksum`, or `<content|file|blob|...>Hash`, and under `cacheKey`, `cache_key`, `CACHE_KEY`, `slotKey`, `slot_key`, or `SLOT_KEY` (hex only; `CacheKey` is not one of them); hash values keyed by a 12 to 14 digit `.sql` migration file name whose slug has no `key`, `secret`, `token`, `password`, or `credential`; `prompt_cache_key` values that are hex, a UUID, or a lower-case id that does not start like a credential (`sk-`, `ghp_`, `xox`, and so on); and UUIDs under `appAccountToken` or an owner-scoped id field such as `user_id`. The key must be the first thing in its segment. A bare word before it (`SECRET hash:`, `api cacheKey:`) cancels the allowance, as does any extra word in the key, such as `HASH_SECRET` or `api_cache_key`.
- `generic-credential-uri`: the passwords `pass`, `password`, `user`, `localpw`, `changeme`, `example`, `test`, `postgres`, and `local`, on any host. A real password is reported on every host, including `localhost` (an SSH tunnel can reach production).
- `jwt`: the two published Supabase local-demo keys, matched in full (header, payload, and signature). A token that keeps the issuer `supabase-demo` but has another signature or claim is reported.
- `curl-auth-header`: the exact placeholders `YOUR_TOKEN_HERE`, `YOUR_API_KEY_HERE`, `<token>`, `${TOKEN}`, and `$TOKEN`.

A hash or key entry applies only when the whole line holds that one pair and no other token of ten characters or more. A real secret on the same line, as in minified JSON, is still reported. The allowed hash on that line is reported with it, because Betterleaks cannot allow one finding and keep another on the same line. Provider keys, AWS key pairs, npm `_authToken` values, GitHub tokens, private keys, and connection URIs with a real password are not allowlisted.

Two optional keys in `secretScanner` change this config:

- `allowlists`: extra entries added after the built-in ones. Each entry has `description`, `rules` (Betterleaks rule IDs), `regexes` (RE2 patterns), and an optional `target` of `secret` (default), `match`, or `line`.
- `configPath`: an absolute path to your own Betterleaks config. It replaces the generated config, so the built-in allowlist does not apply. It cannot combine with `allowlists`. Run `betterleaks config check -c <path>` first.

```json
{
  "secretScanner": {
    "executable": "betterleaks",
    "timeoutMs": 8000,
    "allowlists": [
      {
        "description": "Build ids in release logs",
        "rules": ["generic-api-key"],
        "target": "line",
        "regexes": ["^build_id=[0-9a-f]{32}$"]
      }
    ]
  }
}
```

## Install agent hooks

Run one installer after the package and Betterleaks are available:

```bash
tripwire install claude
tripwire install codex
tripwire install cursor
tripwire install pi
tripwire install oh-my-pi
tripwire install all
```

The installers update these paths:

| Host         | Files                                                             |
| ------------ | ----------------------------------------------------------------- |
| Claude Code  | `~/.claude/settings.json`                                         |
| Codex        | `~/.codex/hooks.json`, `~/.codex/config.toml`                     |
| Cursor Agent | `~/.cursor/hooks.json`                                            |
| Pi           | `~/.pi/agent/settings.json`, `~/.pi/agent/extensions/tripwire.js` |
| Oh My Pi     | `~/.omp/agent/extensions/tripwire.js`                             |

Settings updates use same-directory atomic replacement. Existing file modes, unknown JSON fields, and unrelated Codex TOML bytes remain unchanged. Existing config symlinks remain symlinks.

Pi and Oh My Pi use the native extension API. Their extension paths point to the packaged `tripwire-pi.js` adapter. Pi removes old Claude-style Tripwire hooks from its settings after the extension link is available. The adapter sends one batch to Tripwire for a multi-file edit.

### Manual hook command

Claude Code and Codex use `tripwire-hook` for `PreToolUse` and `PostToolUse`. Codex also requires `hooks = true` in the `[features]` table of `~/.codex/config.toml`.

Cursor uses event-specific commands because some payloads do not include the configured event name:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{ "command": "tripwire-hook --cursor-event preToolUse", "failClosed": true }],
    "postToolUse": [{ "command": "tripwire-hook --cursor-event postToolUse" }],
    "beforeShellExecution": [
      { "command": "tripwire-hook --cursor-event beforeShellExecution", "failClosed": true }
    ],
    "afterShellExecution": [{ "command": "tripwire-hook --cursor-event afterShellExecution" }],
    "beforeReadFile": [
      { "command": "tripwire-hook --cursor-event beforeReadFile", "failClosed": true }
    ],
    "afterFileEdit": [{ "command": "tripwire-hook --cursor-event afterFileEdit" }]
  }
}
```

## Decisions and failure policy

Each applicable rule returns `allow`, `warn`, `ask`, or `deny`. The most restrictive result wins.

Production hook evaluation isolates each rule. If one rule throws, Tripwire logs the defect, treats that rule as `allow`, and continues with later rules. The synchronous library API has the same throw isolation. Effect timeouts do not interrupt synchronous CPU work.

Failure behavior depends on the stage and host:

- A missing personal config uses defaults. Invalid JSON, unknown keys, permission errors, and other read errors deny the next pre-tool call.
- Post-tool scanning still runs when personal config is invalid. It uses the default scanner settings for that call.
- A malformed native single-event hook input returns the host allow response. A malformed private batch is denied.
- Invalid Cursor pre-tool input is denied. Cursor post-tool output cannot be replaced after execution, so Tripwire returns the host allow response.
- Pi and Oh My Pi deny a tool call when the dispatcher fails. A post-tool denial or dispatcher failure stops the session.

PowerShell pre-tool calls are denied because Tripwire does not parse PowerShell grammar. PowerShell post-tool output is still scanned.

Internal errors are written to `~/.claude/tripwire.log`. Logging failure does not change the hook response.

## Built-in checks

Tripwire includes checks for these operations:

- catastrophic shell commands such as `rm -rf /`, fork bombs, and raw-disk writes
- destructive Git commands and optional protected-branch policy
- network scripts piped into a shell
- deletion outside configured build, cache, and temporary paths
- protected files such as `.env`, SSH keys, private keys, and cloud credentials
- redirects, copies, and moves that target protected paths through symlink aliases
- optional package-manager and utility preferences from personal config
- new `TODO`, `FIXME`, fallback, and placeholder markers in code edits

The archive check is narrow. It denies `tar` extraction with `x` or `--extract` when `-C` or `--directory` targets `/` or the home directory. It applies the same destination rule to `unzip -d`. Archive listing, including `tar -tf archive.tar -C /`, is allowed. Tripwire does not inspect archive member paths.

Tripwire parses Bash into one unbash AST. It follows executable commands through control flow, loops, groups, subshells, functions, aliases, substitutions, redirects, wrappers, and configured remote execution carriers. It denies a program when an executable branch or policy discriminator remains unknown.

Protected-path checks compare the submitted path and its resolved target. New writes resolve the deepest existing parent, which prevents a symlink alias from hiding a protected destination.

## Personal config

Personal workflow preferences belong in `~/.config/tripwire/config.json`. A missing file uses open-source defaults. A present file with unknown keys or invalid values fails loudly.

```json
{
  "git": { "protectedBranches": ["main", "production"], "enforceConventionalCommits": true },
  "safePaths": { "relative": ["dist", "build", "node_modules"], "absolute": ["/tmp", "/var/tmp"] },
  "toolPolicies": [
    {
      "rule": "project-package-manager",
      "executables": ["npm", "pnpm", "yarn"],
      "action": "deny",
      "message": "Use the package manager selected by this workspace."
    }
  ],
  "blockedCommands": [
    {
      "pattern": "brew install",
      "message": "Pin an explicit version before installation.",
      "action": "ask"
    }
  ],
  "allowedCommands": [
    { "pattern": "project-safe-tool", "message": "This command is allowed by personal config." }
  ],
  "ruleActions": { "no-verify": "deny" },
  "secretScanner": { "executable": "betterleaks", "timeoutMs": 5000 },
  "shell": {
    "executionCarrierAliases": [{ "command": ["just", "tailnet", "ssh"], "equivalentTo": "ssh" }]
  },
  "inlineImports": {
    "reviewedModules": [
      { "path": "/Users/example/bin/helper.ts", "sha256": "<sha256 of the reviewed file>" }
    ]
  },
  "readProtect": { "allowPaths": ["~/.local/share/example/fake-seeds"] },
  "log": { "enabled": true, "includeAllows": false }
}
```

`readProtect.allowPaths` is optional. It lists absolute directory prefixes that hold fake development data, such as a seed directory with a `credentials.json` that is not a real credential. A file under a listed prefix is exempt from the read rules in the Read tool, in shell read commands, and in the inline-code read check. Entries are literal: no globs and no `..` segments. A leading `~` expands to the hook's home directory. An entry must be absolute after expansion, and config validation rejects `/`, the home directory itself, and any ancestor of the home directory. Tripwire resolves the target to its real path before it compares prefixes, so a symbolic link or a `..` segment cannot leave a listed prefix. A listed prefix never unprotects `.ssh`, `.aws`, or `.gnupg` paths, private-key files (`id_rsa`, `id_ed25519`, `*.pem`, `*.key`), `.git-credentials`, `.netrc`, or `~/.npmrc`. A project-level `.npmrc` is readable without a listed prefix; only `~/.npmrc` is protected from reads, and write protection for every `.npmrc` is unchanged.

`inlineImports.reviewedModules` lists local scripts that you have reviewed. Inline JavaScript such as `bun -e 'import { run } from "./helper.ts"'` or `node -e 'import("./helper.js")'` may load a local script only when it matches a listed entry. Use the object form `{ "path": "/absolute/path", "sha256": "<64 lowercase hex digits>" }`. The hash is required in that form, and Tripwire verifies it against the file's bytes each time, so a replaced or edited file stops matching. A plain absolute path string is still accepted but is unsafe against replacement: it only compares real paths, and Tripwire warns once per session with the hash to pin. The default list is empty, so every local import stays denied. An unlisted file, a symbolic link (as the import path or as the listed entry), a missing file, a hash mismatch, and a computed specifier all stay denied. The import is also denied when an earlier command in the same program can write files, move or link them, or run an unverified program, and when the same source writes or spawns a process. Calls into a reviewed module can pass only inert data and return inert data, so the result cannot become a path or a command.

An execution-carrier alias states that a fixed command path has the same nested-shell behavior as `ssh`. Tripwire inspects the remote command with the same parser and rules. A dynamic remote command remains denied.

`ruleActions` can set a listed workflow-policy rule to `allow`, `warn`, `ask`, or `deny`. Unknown rule names and safety-invariant rule names fail config validation instead of silently weakening policy.

Configurable workflow rules are `brew-mutation`, `chmod-777-recursive`, `defaults-write`, `dscl-mutate`, `git-cherry-pick`, `git-merge`, `git-rebase`, `launchctl-mutation`, `mas-mutation`, `no-gpg-sign`, `no-verify`, `osascript`, `pmset-write`, `rsync-delete`, `scutil-set`, `security-keychain-add-write`, `softwareupdate-install`, `sudo`, `systemsetup`, and `topgrade`.

To allow ordinary cherry-picks, merges, and non-interactive rebases without a permission prompt:

```json
{ "ruleActions": { "git-cherry-pick": "allow", "git-merge": "allow", "git-rebase": "allow" } }
```

All three rules default to `ask`. Interactive rebase remains denied (`git-rebase-interactive`). A rebase whose upstream, `--onto` target, or explicit branch operand matches a configured protected branch, including remote-qualified names such as `origin/main`, still asks (`git-rebase-onto-protected`). Rebase `--exec` / `-x` commands run outside Tripwire's inspection and still ask (`git-rebase-exec`); submitted `rebase.instructionFormat` overrides also ask because they can inject exec instructions. Rebase `--update-refs` or submitted config enabling `rebase.updateRefs` still asks (`git-rebase-update-refs`) because it can also rewrite protected branch pointers outside the named targets; explicit `--no-update-refs` disables these additional updates. Submitted `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `VISUAL`, `EDITOR`, `core.editor`, and `sequence.editor` overrides are denied (`git-editor-override`) for every command that can start an editor, unless their values are `true`, `:`, or empty. Every Git command also denies `-c` keys and environment variables that can name a program or a path, such as `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `alias.*`, `GIT_SSH_COMMAND`, and `GIT_CONFIG_*` (`git-program-setting`, `git-alias-override`). A subcommand that is not a Git command is looked up as an alias with `git config --get alias.<name>`; Tripwire classifies the expansion with the normal policy and denies shell aliases (`!...`) and external `git-<name>` programs. `git fetch` and `git pull` deny `--upload-pack`, `--update-head-ok`, forced refspecs, refspecs that write a local branch, and `<helper>::` remotes; ordinary fetches and pulls stay allowed. `git difftool`, `mergetool`, `send-email`, `credential`, `bisect run`, `submodule foreach`, `grep -O`, `--ext-diff`, `--textconv`, `--output`, `config --list`, and `var -l` are denied. Cherry-pick, including `-e` / `--edit`, and merge, including `--continue` and `--abort`, use the same override protection.

Merge `-e` / `--edit` is denied (`git-merge-edit`) because the editor waits for input that an agent cannot give; a submitted `GIT_MERGE_AUTOEDIT` that enables the editor is denied for the same reason unless `--no-edit`, `-m`, or `-F` is also given. Use `--no-edit`, or pass the message with `-m`. A merge strategy other than Git's built-in `ort`, `recursive`, `resolve`, `octopus`, `ours`, and `subtree` still asks (`git-merge-strategy`) because Git runs it as an external `git-merge-<name>` program. This applies to `-s` / `--strategy` and to submitted `pull.twohead` / `pull.octopus` config, which `git merge` reads when no `-s` is given. A submitted `merge.<driver>.driver` override still asks (`git-merge-driver`) because Git runs that command for each path whose attributes select the driver. These safety rule IDs cannot be configured through `ruleActions`.

Tripwire does not read HEAD to determine the current branch. Allowing `git-cherry-pick` or `git-merge` also permits cherry-picking or merging into a protected branch in the main checkout; as with a local commit, the reflog can help recover it. Review the current branch before using this policy. Later Git invocations in the same shell program still receive their own checks.

`toolPolicies` accepts these optional match fields:

- `argumentsIncludeAll`
- `argumentsStartWith`
- `shortFlagsIncludeAll`

A tool policy also accepts these optional keys:

- `unlessProject`: a list of `bun`, `npm`, `pnpm`, or `yarn`. The policy is skipped (allow, no warning) when the project the command runs in declares one of these managers. Tripwire resolves the command's working directory (including `cd X &&`), applies `--dir`, `-C`, `--prefix`, or `--cwd`, walks up to the nearest `package.json`, and reads its `packageManager` field. Without the field it uses the nearest lockfile (`bun.lock`, `bun.lockb`, `pnpm-lock.yaml`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`) next to or above that file. The skip is ignored when the evidence conflicts: a symlinked `package.json`, a `packageManager` field that disagrees with the nearest lockfile, or lockfiles for several managers. When the key is absent, a policy for `npm`/`npx`, `pnpm`/`pnpx`, or `yarn` skips any project that declares `npm`, `pnpm`, or `yarn`. A `bun` project, a mixed project, and a directory with no `package.json` keep the policy. Set `[]` to turn this off. An unresolved directory (for example `-C "$DIR"`) never skips the policy.
- `exemptSubcommands`: a list of subcommand names the policy ignores, such as `["audit"]`. An entry `name:argument` exempts the subcommand only with that first argument (`config:get`, `audit:signatures`). The entry `pack:remote` exempts `pack` only when every argument is a registry package name with an optional version or dist-tag. When the key is absent, `npm` exempts `view`, `info`, `show`, `search`, `pack`, `publish`, `cache`, `whoami`, `login`, `dist-tag`, `owner`, `token`, `access`, `config get`, `config list`, `config ls`, and `audit signatures`, because they read the registry or have no bun equivalent. These shipped exemptions do not apply when the command sets `--registry`, `--userconfig`, `--globalconfig`, `--prefix`, or `--cache`. `config set`, `config edit`, `config delete`, `ping`, and `audit` stay denied unless you list them. `npm view`, `npm info`, and `npm show` still emit the `consider-bun-info` hint, which suggests `bun info <package>`. Set `[]` to turn this off.

The advisory hints `consider-rg`, `consider-fd`, `consider-duf`, `consider-procs`, `consider-dust`, `consider-bun-info`, and `rg-r-is-replace` show once for each session and rule. Tripwire keys on `session_id` and falls back to the working directory and tool name. It keeps a small state file in the OS temporary directory, expires entries after six hours, caps it at 500 entries, and shows the hint again when the file cannot be read or written. A deny or ask is never throttled.

The lazy-code warning ignores `fallback` when it is an identifier in code (`fallback` parameter, `x ?? fallback`). It still flags `fallback` in comments and string literals. The warning lists only the lines that matched.

Custom blocked commands can use `requiresFlags` and `forbidsFlagValues`. Patterns are parsed as shell tokens, so `git push` matches that command path and does not match `git push-mirror`.

### Decision log

Tripwire appends one JSON line for each hook decision that is not a plain allow (`warn`, `ask`, `deny`) to `$XDG_STATE_HOME/tripwire/decisions.jsonl`. The default is `~/.local/state/tripwire/decisions.jsonl`. Each line has `ts`, `host`, `tool`, `decision`, `rule`, `command` or `path`, `cwd`, and `session_id`. Tripwire scrubs common credential shapes, cuts `command` and `path` at 400 characters, and never records Write or Edit content or tool output. The file rotates at 5 MiB and keeps one `.1` file. Every write is one append, and any write error is ignored, so the log never blocks a tool call.

The `log` config key takes `enabled` (required, default `true`), `path` (an absolute path), and `includeAllows` (default `false`; also logs plain allows). The environment variable `TRIPWIRE_LOG=0` turns logging off. Only the hook writes the log. `tripwire test` does not.

```bash
tripwire stats --since 24h
tripwire stats --since 7d --json
```

`tripwire stats` prints counts by decision and by rule, with the five most frequent commands or paths for each rule. `--file` reads another log.

## Rule bypass

A bypass requires a shell comment, a colon, and a non-empty reason:

```bash
git reset --hard HEAD~1 # tripwire-allow: discard the local experiment after review
```

These forms do not bypass a rule:

```bash
git reset --hard HEAD~1 # tripwire-allow
git reset --hard HEAD~1 # tripwire-allow:
```

The lazy-code rule accepts the same marker in an edited line. Catastrophic rules remain denied when a bypass reason is present.

## Test a rule

`tripwire test` creates a hook event and does not run the command:

```bash
tripwire test 'rm -rf /'
tripwire test --tool=Read --path=.env
tripwire test --post --tool=Bash --stdout='example output'
```

The post-tool example requires Betterleaks.

## Inline code scope

Tripwire inspects inline Python, JavaScript, TypeScript, and shell source. This includes `python -c`, `node -e`, `bun -e`, `deno eval`, literal interpreter heredocs, and supported command wrappers.

Script files, Python modules, package scripts, test runners, formatters, and compilers run under the normal tool policy. The inline-code rule does not inspect their implementations or require an approved list of runner flags. Shell script files and `source` follow the same rule. Arguments after a script name belong to that script.

Inline JSON reads and standard Python hashing are supported. Decoded data and hash output cannot become an unverified file path or callable. Read-only GitHub GraphQL queries pass; mutations, subscriptions, malformed documents, and outbound file arguments remain blocked.

Python inspection supports raw f-strings with literal braces, set literals, chained assignments, bounded literal loops, and JSON values after terminating exception handlers. Subprocesses may use `stdin=subprocess.DEVNULL`; the child command still goes through the normal rules. Metadata APIs, checked plist streams, plain-data `pprint`, byte regex substitutions, bounded zlib operations, and `Bun.stdin.text()` have explicit contracts.

Filesystem glob inspection uses `Bun.Glob` with bounded directory traversal. It retains every possible matching path and checks each file operation. Directory symlink traversal, protected reads, unknown matches, and effects that invalidate the inspected directory state remain blocked.

Shell startup and working-directory changes apply to their invocation. A configured carrier alias must match its complete command prefix. An unrelated command that starts with the same word does not become remote. Explicit zsh expansions are inspected as zsh syntax, and Git's numeric `merge.renameLimit` setting passes without allowing settings that name executable programs.

An agent can write a script file and run it. Tripwire accepts this limit. It does not prove the safety of every executable, dependency, or script. Direct destructive commands, protected-path checks, Git rules, and secret scanning still apply.

For an optional check of a longer shell workflow, inspect one file snapshot and execute the same bytes:

```bash
tripwire run-script ./scripts/inspect-and-build.sh -- first-argument
```

The runner reads the file once, checks the exact UTF-8 bytes, and sends those bytes to `/bin/bash -s`. Script arguments are included in value analysis. A denied or approval-required script does not start.

## Library API

```typescript
import { allow, ask, deny, warn } from '@seanmozeik/tripwire';
import type { Config, Decision } from '@seanmozeik/tripwire';
```

## Development

```bash
bun install --frozen-lockfile
bun run format:check
bun run lint
bun run typecheck
bun test
bun run build
bun run verify
```

`bun run build` creates these artifacts:

- `dist/tripwire.js`: minified portable runtime for Bun 1.4 or later.
- `dist/index.js` and `dist/index.d.ts`: public library bundle and declarations.
- `dist/tripwire-cli.js` and `dist/tripwire-hook.js`: runtime-selecting command launchers.
- `dist/tripwire-pi.js`: Pi and Oh My Pi adapter.
- `packages/darwin-arm64/bin/tripwire`: Apple Silicon bytecode executable.

`bun run verify` runs the format check, lint, type check, tests, and build. `prepublishOnly` calls the same local command.

Publish `@seanmozeik/tripwire-darwin-arm64` before `@seanmozeik/tripwire` for each release. The main package uses an exact optional dependency on the matching native package version.

## License

MIT. See [LICENSE](LICENSE).
