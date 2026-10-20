# Host behavior

Tripwire normalizes host payloads before it runs rules. Each host still has a different response format and failure policy.

## Claude Code

Claude Code uses canonical `PreToolUse` and `PostToolUse` events. Warnings use `hookSpecificOutput.additionalContext`. A deny or ask decision uses `hookSpecificOutput.permissionDecision`.

The installer updates `~/.claude/settings.json` and registers `tripwire-hook` for both event phases.

## Codex

Codex events include `turn_id`. Tripwire uses that field to select Codex response formatting.

Codex warning responses use `systemMessage`. Tripwire does not send `hookSpecificOutput.additionalContext` to Codex. Pre-tool deny and ask decisions use the canonical permission fields.

The installer validates both files before it writes either one:

- `~/.codex/hooks.json`
- `~/.codex/config.toml`

It publishes `hooks.json` first, then sets `hooks = true` in the `[features]` TOML table. The first file is inactive until the feature is enabled. A retry repairs a first-file-only update.

## Cursor Agent

Cursor uses lower-camel event names and several event-specific payload shapes. Installed commands include `--cursor-event <name>` because some payloads omit that name.

Cursor pre-tool events return `permission: allow` or `permission: deny`. An `ask` result becomes a deny because an unattended Cursor hook cannot ask a person.

Cursor post-tool hooks are observational. The tool has already returned output, so Tripwire cannot replace it through the Cursor response. Post-tool failures return the host allow shape.

The installer updates `~/.cursor/hooks.json`.

## Pi and Oh My Pi

Pi and Oh My Pi load `tripwire-pi.js` through their native extension API:

- Pi: `~/.pi/agent/extensions/tripwire.js`
- Oh My Pi: `~/.omp/agent/extensions/tripwire.js`

The adapter resolves the native `tripwire` file beside the built extension. A multi-file edit becomes one canonical batch and one child process.

Pre-tool dispatcher failure, invalid JSON, and deny or ask results block the tool call. A post-tool denial or dispatcher failure reports an error and aborts the session. The adapter has a 60-second child-process timeout.

The Pi installer also reads `~/.pi/agent/settings.json`. It makes the extension link available before it removes old Claude-style Tripwire hook entries. Oh My Pi has no settings rewrite.

## Tool names

The dispatcher maps host tool names to its canonical names:

| Input names                                     | Canonical name |
| ----------------------------------------------- | -------------- |
| `bash`, `exec`, `shell`, `run_command`          | `Bash`         |
| `read`, `read_file`                             | `Read`         |
| `write`, `write_file`                           | `Write`        |
| `edit`, `edit_file`, `multiedit`, `apply_patch` | `Edit`         |
| `webfetch`, `web_fetch`, `fetch`                | `WebFetch`     |
| `powershell`                                    | `PowerShell`   |

Write-protection follows the input, not the tool name. Any tool input that carries `file_path` (also in each `edits[]` entry of a `MultiEdit`), `notebook_path` (`NotebookEdit`), or an `apply_patch` body (`*** Update File:`, `*** Add File:`, `*** Delete File:`, and `*** Move to:` headers, in `input`, `patch`, `command`, or `diff`) has every path checked by the protected-path rules. Protected paths match without regard to case.

PowerShell pre-tool calls are denied because Tripwire has no PowerShell parser. PowerShell post-tool output is normalized for secret scanning.

## Package paths

The main registry package installs `tripwire` and `tripwire-hook` as Bun launchers. It also provides the public library bundle at `dist/index.js` and declarations at `dist/index.d.ts`.

On Darwin arm64, the launchers select the optional `@seanmozeik/tripwire-darwin-arm64` executable. Host installers write this direct executable path into agent settings. On other systems, the launchers and installed hooks run `dist/tripwire.js` with Bun. `TRIPWIRE_FORCE_PORTABLE=1` forces this fallback for diagnostics.

## Betterleaks

Post-tool scanning requires Betterleaks 1.5.0 or later on `PATH`, unless personal config sets an absolute executable path. Tripwire sends tool output on stdin and reads the JSON report from stdout. It does not use a shell or a temporary scan file. It does write one generated Betterleaks config per process (`--config`, mode 0600, private temporary directory). The allowlist features were verified on Betterleaks 1.9.0.

Scanner execution has its own process timeout. Missing executables, timeouts, non-zero exits, and malformed reports produce a post-tool denial on hosts that support one. Output above 4 MiB is scanned in part (the first 3 MiB and the last 1 MiB), and a clean result gives a `secret-scanner-skipped` warning that names the unscanned middle instead of a timeout. Output above 32 MiB is not scanned and gives the same warning. Every tool result is scanned, not only Bash, PowerShell, Read, and WebFetch: Tripwire walks the response and scans each string leaf longer than 16 characters (Grep, Glob, Task, MCP text blocks, WebSearch, notebook cells, and unknown tools). Claude Code and Codex receive the warning as context. Cursor receives it as `agent_message`.

A secret block gives the redacted output once, in the `reason` field. Claude Code and Codex get `{"continue":true,"decision":"block","reason":...}`. Cursor post-tool hooks cannot replace output, so a block returns the allow shape. If a host shows the reason twice, the host repeats it: Tripwire writes it once.

## Shell parsing

Tripwire uses `unbash` 4.0.10 as its only Bash parser. It walks the typed AST, including lazy word parts and nested parse errors, then produces one security model for all rules. The model covers control flow, loops, cases, groups, subshells, substitutions, redirects, pipelines, static scalar assignments, local functions and aliases, wrapper commands, globs, and narrow same-program `mktemp` path provenance. Unresolved executable names, unresolved nested-shell source, `eval`, unresolved definitions, and computed policy discriminators fail closed.

Wrapper commands expose their inner command to the same rules. `env -S` and `--split-string` are split with env's own rules (whitespace, quotes, `\_`, `\$`); a string that expands `$`, uses `\c` or an unknown escape, or is computed denies. Shell options that take a value (`-O`, `-o`, bundled `-euo`) cannot hide the `-c` program, and getopt-style command options (`su -lc`, `--command=`, `flock -nc`, `script -qc`) are read in every form. `sudo -s`, `sudo -i`, `doas -s`, `parallel`, `source <(...)`, and `make`/`just` options that carry inline text (`make -E`, `make -f -`, `just -c`) are analysed or denied. `make`, `just`, `mise run`, and `source file` still run files that Tripwire does not read.

The archive rule checks extraction mode and explicit destination flags. It does not inspect archive member paths.
