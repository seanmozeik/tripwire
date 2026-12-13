# Changelog

This file records notable project changes. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.0] - 2026-12-13

### Added

- Inspect nested Python, JavaScript and TypeScript supplied through command arguments, heredocs and standard input. Check each command and working directory that a branch can select.
- Let Code Mode hosts pass the current cell's stored values as an optional third argument to `decide`. Existing callers and config files need no changes.
- Inspect local JavaScript and TypeScript modules that export only literal data without running them.
- Check file operations on up to 1,024 names from a directory listing. Larger listings still support counts and metadata.

### Fixed

- Track changes through aliases, generators and callbacks so a later operation cannot rely on a stale path or command.
- Check the working directories an exception handler can reach after a directory change.
- Measure parser CPU time on the inspecting thread when available so background compilation does not cause spurious denials.

## [0.14.0] - 2026-10-26

### Fixed

- Scope inline-code startup checks to the affected invocation. Match complete execution-carrier aliases, so a configured multiword SSH carrier does not make every command with the same first word remote.
- Inspect valid raw Python f-strings with escaped literal braces and expose executable interpolation that the parser previously treated as text. Support set literals, chained assignment, finite literal loop values, and normal JSON state after terminating exception handlers.
- Retain bounded filesystem glob candidates with Bun.Glob and check every candidate operation. Keep directory symlinks, protected paths, and changes that invalidate the inspected listing behind the existing safety rules.
- Add explicit contracts for metadata-only filesystem checks, subprocess stdin=DEVNULL, data-only string and byte regex substitutions, checked plist streams, plain-data pprint, bounded zlib operations, and Bun stdin reads.
- Inspect explicit zsh parameter expansions as typed data. Accept a validated numeric merge.renameLimit without allowing executable Git configuration.
- Judge every kill pattern as a regular expression. Each `|` branch must hold a literal run of three letters or digits, must not be only digits, and must not be the user name or a part of the home directory, `/Users`, `/Library`, `/System`, `/usr`, `/bin` or `/private`. `sean|node`, `node|1`, `sl*p`, `[a-z]`, `se` and `Users` are denied, and the `[s]leep` idiom still passes.
- Deny a `pkill` or `killall` pattern that Tripwire cannot read, such as `$USER`, `$(whoami)`, `$HOME` or `~`.
- Apply the same pattern judgement where `pgrep` feeds `kill` or `xargs kill`.
- Allow the attached form `pkill -f'sleep 600'` when its pattern is specific.
- Deny a `pkill` or `killall` pattern that is the user name or part of the home directory path (`-f maya`, `-f /Users/maya`, `-f Users`). Such a pattern matches every process that was started from the home directory. Tripwire reads the home path and user name when it runs.
- Deny `pkill` and `killall` when an option follows the first pattern. macOS reads every word after the first pattern as another pattern, so `pkill -f 'sleep 600' -U maya -P 1` signalled every process whose command line held `maya` or `1`. The deny message tells the agent to kill one known PID or to put every option before the pattern.
- Stop counting user and group selectors (`-u`, `-U`, `-G`) as a specific target, and stop counting `-P 0`, `-P 1`, `-g 0`, `-g 1` and `-t -`. A specific `-P pid`, `-g pgrp`, `-s sid`, `-t tty` or `-F file` still counts. A pattern of only digits, or one that repeats a `-u` or `-U` user name, is not specific. `killall -c name` is read as a name pattern.

## [0.13.0] - 2026-10-19

This release follows the [19 October blocked-call review](docs/friction-2026-10-19.md). It removes false blocks that the review found in recorded agent sessions. Two rounds of adversarial testing then closed gaps in the loosened rules and in rules that already existed. Each loosened rule has paired tests for the unsafe variant.

### Added

- Add a decision log. Tripwire appends one JSON line for each `warn`, `ask`, and `deny` decision to `$XDG_STATE_HOME/tripwire/decisions.jsonl` (default `~/.local/state/tripwire/decisions.jsonl`). It scrubs secrets, cuts text at 400 characters, rotates at 5 MiB, and ignores write errors. The `log` config key (`enabled`, `path`, `includeAllows`) and `TRIPWIRE_LOG=0` control it. `tripwire test` and the build smoke tests do not write it.
- Add `tripwire stats [--since 24h] [--json] [--file path]`. It prints counts by decision and rule with the top five example commands for each rule.
- Check Git state before a decision. `commit --amend` passes when HEAD is on no remote ref. `branch -D` passes when the tip is on a remote ref or merged. `reset --hard` passes on a clean tree when no commit is lost. `checkout` and `restore` pass when the paths have no uncommitted change. Any probe failure keeps the earlier deny. The probe uses no shell, a scrubbed environment, and no user hooks.
- Gate program execution on every Git command: `-c` keys and environment variables that name a program or path, aliases (`-c alias.*`, `GIT_CONFIG_*`, and aliases from config, which are resolved and judged), `fetch` and `pull` options and refspecs, `ext::` and other helper remotes, editors, `difftool`, `bisect run`, `submodule foreach`, and `git config --list`.
- Classify read-only Git plumbing as free reads and handle `git apply` of a literal patch file. Allow `apply -R` for a patch the same command saved.
- Classify every `gh` command. Reads pass. Pull request writes (`merge`, `close`, `edit`, `comment`, `review`, `create`, `ready`, `reopen`) ask. Other writes, `gh alias`, `gh extension`, unknown subcommands, token output, foreign hosts, credential headers, and computed endpoints are denied. A test fails when the core command list differs from the saved `gh --help`.
- Accept read-only GraphQL queries through `gh api` with typed fields.
- Add `unlessProject` and `exemptSubcommands` tool-policy options. A project that declares one package manager skips the policy for that manager only. `npm view`, `info`, `show`, `search`, and `pack` of a registry name need no change.
- Show each `consider-*` hint once per session.
- Add `secretScanner.allowlists` and `secretScanner.configPath`. A built-in Betterleaks allowlist covers benign hits and keeps true positives. Scan output above 4 MiB as its first 3 MiB and last 1 MiB. Scan every tool's text output, decoded URL-encoded text, and each `Authorization` header on a line.
- Add `readProtect.allowPaths` for absolute directories whose protected-looking files are safe to read.
- Add `inlineImports.reviewedModules` for local modules that inline code may import. Entries take `{ path, sha256 }`. The list is empty by default.
- Support more inline Python (`global`, adjacent string literals, multi-clause comprehensions, deeper recursion, `random`, `collections`, `tomllib`, `tempfile`, read-only `tarfile` and `xml.etree`) and inline JavaScript (`Intl`, more array and string methods, `deno eval` options).
- Judge `awk`, `sed`, `perl`, `ruby`, `lua`, `php`, shell variants, `vim`, `ed`, and helper-program options (`tar`, `zip`, `man`, `less`, `fzf`, `rg --pre`) by their code. Deny the exec and file constructs.
- Unwrap more launchers (`env -S` and every `env` option, `sudo`, `doas`, `su -c`, `parallel`, `tmux`, `screen`, `at`, `systemd-run`, `nsenter`, `nvm exec`, and others) and judge the inner command.
- Add a shared protected-write list used by the Write and Edit tools, inline code, redirects, `tee`, `cp`, `mv`, `sed -i`, `curl -o`, and about 40 other writers: shell startup files, `~/.claude` settings and hooks, `~/.config/tripwire`, fish and Nushell config, `~/bin`, `~/.local/bin`, `.git/hooks`, launch agents, `mise` and direnv files, and credential files. The Write and Edit tools may still change project-level `mise.toml` and `.envrc`.
- Deny reads of protected files through Bash readers and wrappers (`cat`, `sed`, `jq`, `cp`, `curl -d @`, `g`-prefixed tools, `find -exec`, and more). Protect backup copies (`.bak`, `~`) of protected names. Allow `.env.example` and its siblings.
- Route `MultiEdit` `edits[]`, `NotebookEdit`, and `apply_patch` paths through path protection. Match protected names without regard to case.
- Check `PATH`, `HOME`, and `TMPDIR` overrides, link tracking inside one command, `mktemp` provenance, and temp-root links before trusting a path.

### Changed

- A package-manager tool policy with no `unlessProject` now skips any project that declares `npm`, `pnpm`, or `yarn` (by `packageManager` field or lockfile), not only the same manager. `npx tsc` and `pnpm install` no longer trip `use-bunx-not-npx` and `use-bun-not-npm` in a pnpm project. Bun projects, mixed lockfiles, and directories with no `package.json` keep the denial.
- The shipped `npm` exemptions now also cover `pack` (every form), `publish`, `cache`, `whoami`, `login`, `dist-tag`, `owner`, `token`, `access`, `config get|list|ls`, and `audit signatures`. `config set|edit|delete` stay denied.
  ||||||| dbf37a8
- Allow `rm` of a few literal files inside a Git repository when each file is untracked, ignored, or tracked and equal to HEAD (no `-r`, no directory, at most 25 files, and no earlier command in the program that can write a file). A tracked file with an unstaged edit, a staged edit, or an edit that `skip-worktree` or `assume-unchanged` hides stays blocked, and so does another letter case of a tracked name. The check asks Git through the existing state probe. The denial message names this rule.
- Allow `kill` with a target that Tripwire can trace to PIDs: `$(lsof -t <selector>)`, `$(pgrep [-f] <pattern>)`, `$(cat <name>.pid)`, a `for` loop over those, and `xargs kill` fed by them (with `sort`, `uniq`, `head`, `tail` filters). `lsof` needs `-t` and a selector, and `pgrep` needs a specific pattern, so neither can select every process. A PID from any other variable or command stays blocked. `kill 0`, `kill 1`, `kill -1` (also after a signal, as in `kill -KILL -1`), and negative PIDs are now denied (`kill 0` and `kill 1` were allowed before). `pkill` and `killall` with no name, or a name that matches everything (`.`, `.*`, `^`), are now denied.
- Unwrap `caffeinate` like the other wrappers. `-w <pid>` and `-t <seconds>` only wait, so a computed value passes, and `caffeinate -w <pid>; cmd` and a bare `caffeinate` run no inner command.
- Allow `gh pr update-branch`, and allow `gh pr merge <number> --match-head-commit <40-hex sha>` with a literal number and, when given, a literal `-R owner/repo`. GitHub refuses the merge when the head moved. Other merges, and `--admin` merges, still ask. `gh run rerun`, `gh run cancel`, `gh workflow run`, `gh workflow enable`, and `gh workflow disable` ask instead of being denied. `gh run delete` stays denied.
- Allow `gh api repos/o/r/actions/runs/$id` inside `for id in $(gh run list --json databaseId --jq '.[].databaseId')`. The list must be one `gh run|pr|issue|release|workflow list` call with literal flags, `--json`, and a `--jq` filter that ends in `.databaseId`, `.id`, or `.number`. The endpoint needs a literal path head, and the method stays GET.
- Track every value that a variable can hold after paths that disagree: an assignment behind `&&` after a command that can fail, an `if` with two literal branches, or a loop over literals. An unassigned path counts as an empty value, unless the hook process defines that name. The word stays dynamic for every rule except those that judge each value. `rm`, `cp`, `mv`, and the other write-operand rules do this; they refuse the word when any value is unsafe. Redirect targets and patterns are not expanded.
- Library, launcher and Pi extension builds use tsdown. Declarations ship as `dist/index.d.ts` (was `dist/types/`).
- Match `rm` safe scopes (`node_modules`, `build`, `DerivedData`, `.cloudflare`, and others) at any path segment inside a project. A project cwd needs a project marker. Temp roots themselves cannot be deleted.
- Resolve several variables in one word, `for` loops over literal lists, `..`, `~`, `$TMPDIR`, one dynamic path segment under a literal directory, globs, `rsync --files-from`, and `readlink -f` in redirect and transfer targets.
- Allow computed pathspecs after `--` for `git add` and `git mv`, local wrapper functions that call `"$@"`, and `chmod` that only narrows access. Tighten `chmod` special bits, recursive `chmod`, `chown`, and `dd` to devices.
- Allow BSD `sed -i ''`, `chmod` and `format-patch -o` inside `~/dev`, and `awk -f` script files.
- Deny `process.env` and `os.environ` reads of any name not on a short allowlist, and any use of the whole environment object.
- Deny inline code reached through an unknown flag with a separate value, or through a capitalised or versioned interpreter name. Deny unbounded loops and huge literal allocations in inline code.
- Deny `mise trust` unless the config is inert and inside the project, and deny `deno eval` permission flags.
- Deny plain `git push` on a protected branch, `+refspec` pushes, bundled force flags, and long-option prefixes such as `git clean --for`.
- Replace the `git stash` advice in checkout and restore denials with a saved patch. A stash is shared by every worktree.
- Make `# tripwire-allow` unable to lift the denials for protected writes, protected reads, `chmod`, `dd`, and `gh`.
- Set the package author to Sean Lees. Check in `bun run verify` that both packages list and ship `LICENSE` and `README.md`, that their licenses match, and that their authors match.
- Run tests with a 60 second timeout. The Git tests start real processes.
- Decide more Git commands from repository state instead of asking. Every probe still uses no shell and a scrubbed environment, and any probe failure keeps the earlier verdict:
  - `git apply -R` (or `--reverse`) passes when `git apply --check` accepts the patch, whether it is a readable file or piped from `git show` or `git diff`. A checked `--index` apply passes on a dirty tree when none of the files it changes has uncommitted edits. `--3way`, `--reject`, `--unsafe-paths`, and `--directory` still ask.
  - `git rm <paths>` passes when every path is literal, tracked, and equal to HEAD. A modified, staged-new, untracked, glob, or whole-tree path, `-f`, and a computed path still ask or deny.
  - `git reset [<tree>] [--] <paths>` passes, because it only unstages. `git reset <rev>`, `--soft`, `--keep`, and `--hard` keep their verdicts.
  - `git rebase <base>` of the checked-out branch passes when no remote-tracking ref holds any commit in `<base>..HEAD`, and the upstream tracking ref exists when one is configured. A protected current branch, a branch argument, `--exec`, strategies, `--autostash`, and interactive use keep their verdicts. Rebasing onto a protected base no longer asks when the rewritten commits are unpushed. A `git-rebase` rule action still applies to this verdict.
  - `git checkout [<tree>] -- <files>` and `git restore [--source=<tree>] <files>` pass in a linked worktree, even when the files have uncommitted changes, when every path is one tracked file. A directory, glob, `.`, `:/`, untracked path, `-f`, and a path outside the tree stay denied, and the main checkout keeps its rule.
  - `git update-ref refs/heads/<name> <new>` passes for an unprotected local branch. Protected names (in any letter case), remote-tracking refs, tags, `HEAD`, `-d`, and `--stdin` stay denied.
- Allow computed arguments to `git commit-tree`, and computed values for `git update-ref` and `git branch` when each computed word is `$(git rev-parse ...)`, `$(git write-tree)`, `$(git commit-tree ...)`, or a variable assigned from one in the same command. Ref names must stay literal.
- Exempt `Merge `, `Revert "`, `fixup! `, and `squash! ` subjects from the Conventional Commits rule, and accept `--file=`, `--reuse-message=`, and `--reedit-message=` as message sources.

### Fixed

- Accept ordinary Python standard-library work in inline code. The 57 false blocks of one day came from `uuid`, `time.mktime`, `re.subn`, `secrets`, `io`, `Module "…" can execute code that was not inspected`, comments inside brackets or call arguments, `del name`, generators, computed dictionary keys, and keyword arguments on data methods. Pure calls are now modelled for `uuid`, `time`, `re`, `secrets`, `math`, `statistics`, `itertools`, `functools`, `operator`, `struct`, `binascii`, `hmac`, `hashlib`, `unicodedata`, `decimal`, `fractions`, `string`, `base64`, `urllib.parse`, `dataclasses`, `enum`, and `typing`. `io.StringIO` and `io.BytesIO` work as in-memory buffers (also for `csv`); `io.open` and `io.FileIO` stay uninspected. Field-only `Enum`, `NamedTuple`, `TypedDict`, and `@dataclass` classes pass. The evaluation CPU budget rises from 40 ms to 100 ms. Process, socket, `ctypes`, `importlib`, `pickle`, `marshal`, `eval`, `exec`, `urllib.request`, `http.*`, and every third-party module (PIL included) stay denied, and paired tests prove each.
  ||||||| dbf37a8
- Allow `cd ~/dev/x && sed -i ... && OUT=/private/tmp/...; rm -rf "$OUT"; bunx tsdown --out-dir "$OUT" ...`. The assignment sat behind `&&` after a command that can fail, so `OUT` was unknown on the path where `sed` failed, and `rm` refused the word. `rm -rf "$OUT"` and `rm -rf $OUT` now pass when every possible value is safe. `rm -rf "$OUT/sub"` stays blocked: the unset path would remove `/sub`. Write `;` between the commands to avoid the question.
- Stop `dynamic-option-word` from blocking a word that cannot start with a dash: `$S/st*.log` when more than 128 files match the pattern, `$VAR/x` and `$VAR.ext` when the variable holds a known value that does not start with `-`, a variable whose known value starts with `/`, and `cp` or `mv` operands of the form `$VAR/<literal tail>` after a sourced file (`. env.sh`). For a sourced variable the rule stays strict for every other command and shape: `rm`, `$VAR` alone, a tail that does not start with `/`, and a tail with another expansion are still reported. The tradeoff: a word that starts with `-` and continues with `/` is an illegal option for `rm`, `cp`, and `mv`, or names a destination that the command line already shows. Other rules still judge the destination of the copy, so `. env.sh; cp $S/a.pdf "$L/"` is still denied for its unresolved destination.
- Allow a redirect to a name with one unknown part when the directory is known: `> fu-lead-$l.txt` after a resolved `cd`, and `> "$S/st$i.log"` with a literal `S`. Each unknown part must follow literal text in its own component, so `> $P/out.json`, `> $l`, `> $l.txt`, `> $S/$f.md`, `> ~/x$l`, `> ../x$l`, and two unknown parts in one name stay blocked. A maybe-unset variable in a redirect target stays blocked too. Rules still check the name under every fill that could spell a protected file such as `.env`, `.zshrc`, or an SSH key.
- Tell the agent what to write when `xargs -I{} sh -c '... {} ...'` is denied: pass the item as a positional parameter, `xargs -I{} sh -c 'cmd "$1"' _ {}`. A hostile file name in the script text would run as code. The positional form with a literal quoted script stays allowed.
- Deduplicate secret findings and redact in one pass. Repeated secrets no longer produce nested `[REDACTED:…]` tags.
- Emit post-tool warnings. They were dropped before.
- Allow a `secrets.json` scratch file under a temporary directory.
- Show only matching lines in the `lazy-code-marker` warning, and stop flagging `fallback` used as an identifier.
- Read `env -iu NAME cmd`, `bash -O opt -c`, and `sudo -Hu user cmd` correctly. These ran the wrong word as the command.
- Keep the unpushed-commit proof for `git commit --amend` behind wrappers. `nice`, `ionice`, `time`, `env`, and similar launchers were counted as commands that change the repository, so `nice -n 19 git commit --amend -F msg` and `nice -n 19 git -C dir commit --amend -F msg` were denied. Staging commands (`add`, `mv`, `rm`, `apply`, `restore`) no longer invalidate a check that reads only HEAD and remote-tracking refs, so `git add file && GIT_EDITOR=true git commit --amend --no-edit` passes. An earlier push, fetch, checkout, or commit in the same command still invalidates it, and a pushed commit is still denied.

## [0.12.0] - 2026-10-19

### Added

- Load `require('<package>/<file>.json')` in `node -e` and `node -p` as data. Tripwire resolves the specifier from the startup directory through the package's own exports or `node_modules`, the same way Node does. Code modules, extension fallbacks, links to other file types, and exports that map to a different file stay denied. Other runtimes keep the previous policy, because they can remap specifiers.
- Support the Python `csv` module: readers on files, standard input, or data, and writers on files or standard output. Rows are data and cannot become paths or calls. `open()` accepts `newline=''`.
- Configure ordinary cherry-pick, merge, and non-interactive rebase decisions through `ruleActions`. All three default to `ask`; separate safety checks remain active.

### Changed

- Upgrade Effect and Platform Bun to stable 4.0.5, migrate CLI imports to `effect/cli`, and update Effect TSGo to 0.53.4.
- Update JavaScript parser dependencies and the development toolchain, including de-clank 0.1.11, Oxlint 1.88.0, and Oxfmt 0.73.0. Apply the new spacing policy.
- Upgrade Unbash from 4.0.11 to 6.0.0. Handle ordered command items, declaration assignments, redirected compound and function bodies, flattened `elif` branches and logical tests, and structured glob parts. Use canonical child traversal for lazy syntax in shell-state checks and fail closed on truncated arithmetic.

### Fixed

- Keep static variables and the working directory through `&&` lists. A command after `&&` starts from the state where the commands before it succeeded, so `cd dir && S=/path && cmd > "$S/out"` resolves the redirect. A resolved `cd` followed by `&&` no longer makes the rest of the program unresolved.
- Treat the literal targets of `mkdir -p` as known directories for a later `cd` and for paths under them in the same command. Protected-path and destructive rules still check the resolved paths.
- Analyze a background statement (`cmd &`) in its own scope, as Bash runs it in a subshell. `cd /tmp & rm -rf src` was checked in `/tmp`, but Bash runs `rm` in the original directory.
- Guard rebase execution, instruction-format injection, protected branch targets, and additional ref updates. Check submitted editor, hooks-path, and environment-based Git config overrides, including through shell variables, functions, and aliases.
- Deny interactive merge editors and require approval for external merge strategies and submitted custom merge drivers, even when ordinary merges are allowed by config.
- Align the published Effect peers with the stable platform runtime. Fresh library installs could otherwise mix a pinned release candidate with a stable transitive dependency and fail to import.
- Handle shorthand object bindings from the updated JavaScript parser while retaining destructive-function tracking. Reject object-binding defaults whose effects are not inspected, including defaults on renamed bindings.

## [0.11.1] - 2026-09-28

### Fixed

- Classify package install and removal commands as package operations. Inspect commands forwarded by `pnpm dlx` and `yarn dlx`, including pnpm shell mode.
- Recognize Node's short version flag and read-only mise commands after global options.
- Support tuple-form Python type checks, built-in defaultdict factories, string prefix and suffix operations, JavaScript `at`, and ZIP metadata through iteration and indexing. Keep data-derived paths and callable values subject to inspection.
- Accept local rsync include and exclude patterns while retaining protected-path and remote-transfer checks.
- Check the final symbolic link when shell deletion unlinks it. Continue to resolve links in parent paths and check traversal through links.
- Distinguish rejected destructive operations from unsupported inline-code inspection in denial messages.

## [0.11.0] - 2026-09-23

### Added

- Inspect inline functions as values. Arrow functions, function declarations, `def`, `lambda`, plain classes, and callbacks passed to builtins are analyzed with their real arguments and lexical scope, and callbacks that can run many times are treated like loops.
- Support ordinary inline data code: comprehensions, tuple and rest bindings, `try`/`except`/`finally`, `while`, `throw`/`raise`, walrus assignments, template and f-strings, `null`, `new Date()`, regex literals, and per-function contracts for common standard-library modules. Importing a module does not authorize its members.
- Bind trailing interpreter arguments to `sys.argv` and `process.argv`.
- Unwrap `mise exec`, `direnv exec`, `dotenv`, `op run`, `doppler run`, `infisical run`, `aws-vault exec`, `nix develop`, `nix-shell`, `devbox`, `pixi`, `pdm`, `hatch`, `conda run`, `fnm`, `asdf`, `rbenv`, `pyenv`, `volta`, `caffeinate`, `corepack`, `uvx`, `busybox`, and `toybox`. Every other rule checks the inner command. Wrappers that load project environments mark inline startup as unverified unless mise configuration can be checked statically.

### Changed

- Inspect safe `mise exec` and `mise x` inline interpreters using static TOML, dotenv, profile, parent/global/system config, and backend checks. Never execute mise, templates, or plugins during inspection; reject unverified startup effects.
- Supply real items to builtin callbacks and comprehensions over precise lists of at most 128 items, carrying reducer accumulators and preserving mutation safeguards.
- Track the working directory through literal `cd`, `pushd`, `popd`, subshells, and wrappers, and apply it to every path rule. An unknown directory blocks relative operations and is carried into forwarded commands.
- Expand `~` from a tracked `HOME`. A dynamic or unset `HOME` fails closed.
- Route inline rename, copy, move, and symlink calls through the shell transfer policy, so they get the same decision as `mv`, `cp`, and `ln`.
- Limit inline evaluation by CPU time, and bound shell glob expansion: recursive patterns and relative patterns in an unknown directory are not expanded.

### Fixed

- Check enabled mise idiomatic version files through the configured ancestor ceiling. Reject non-plain versions and unverified plugins, naming the file or plugin in the denial.
- Allow statically safe mise startup in activated agent shells, including supported global settings and verified core backend metadata. Report the config key, environment variable, plugin, or parse failure behind a startup denial, and cover the real CLI in a hermetic child process without the test preload.

- Report inline syntax errors with language, line, column, and a bounded excerpt. Explain literal `\n` in single shell quotes and identify unexpected failures as internal inspector errors.
- Isolate tests from the developer's home, launch directory, temporary-directory contents, and executable overrides. Replace elapsed-time assertions with inspection-budget outcomes.
- Protect directory destinations for `mv`, `cp`, `ln`, `rsync`, and `install`. `mv x ~/.ssh` and `cp x ~/.ssh/` were allowed.
- Block tool wrappers that previously hid the inner command, such as `mise x -- rm -rf /`.
- Stop checking forwarded commands against the hook directory after an unknown `cd`.
- Keep redirect targets when `xargs` forwards to a package runner.
- Allow read-only `git branch` forms with a computed `-C`.
- Classify relative deletions after `cd` by their resolved location.

## [0.10.0] - 2026-09-15

### Changed

- Limit interpreter inspection to inline source. Allow script files, Python modules, named package scripts, formatters, compilers, and test runners.
- Preserve shell argument values and execution context through package wrappers. Keep destructive-command, Git, and protected-file checks active.

### Added

- Support inline Bun JSON-file reads, Python hashing, common uv wrapper options, and parsed GraphQL queries.

### Fixed

- Check startup options for inline stdin source and retain working-directory restrictions through package wrappers.
- Inspect shell source supplied through stdin device paths.

## [0.9.2] - 2026-09-12

### Fixed

- Support common inline Python ZIP reads and writes, directory listings, text diffs, text encoding, and writes filtered to a fixed list of filenames. Apply file policy to archive paths, source files, and output destinations.
- Support local JavaScript JSON-file imports as data, with the existing protected-file read checks.
- Verify that JSON imports resolve to regular JSON files, rejecting directories and links to executable modules.
- Normalize supported keyword arguments against library call signatures and share standard codec validation between file operations and text conversion.

## [0.9.1] - 2026-09-12

### Fixed

- Allow direct execution of local Python, JavaScript, and TypeScript files without a review marker, including supported Bun, Deno, and uv run commands. File contents and imports use the same trust boundary as project scripts.
- Apply reason-bearing review markers to interpreter invocation restrictions. Continue to check separate shell commands and inspected inline code for destructive operations.

## [0.8.0] - 2026-08-31

### Added

- Added an AST-backed Bash security model with typed values, nested invocation discovery, static scalar, local function, and alias binding, and narrow same-program temporary-path provenance.
- Added a reduced rollout corpus with safe and adversarial cases for control flow, loops, groups, subshells, command and process substitutions, quoting, Git policy, redirects, wrappers, and temporary paths.
- Added configurable SSH-equivalent execution carriers, bounded literal base64 shell-input inspection, fixed-list loop values, static scalar path composition, and same-program background PID capabilities.
- Added `tripwire run-script` to inspect one script snapshot and execute those exact bytes with Bash.
- Added typed personal action overrides for workflow-policy rules such as `no-verify`. Safety invariants are not configurable.

### Changed

- Replaced `shell-quote` and the separate shell scanners with `unbash` 4.0.10 as the only Bash parser.
- Updated de-clank to 0.1.8 and moved Bash analysis into one module directory.

### Fixed

- Allowed inspectable compound shell programs while keeping malformed syntax, dynamic execution, dynamic shell source, and `eval` fail-closed.
- Kept computed policy discriminators fail-closed and denied mutating `gh api` requests that could bypass Git workflow policy.
- Allowed `git clean -dn` previews while keeping destructive clean operations denied.
- Classified `git diff-tree`, `git write-tree`, read-only `git remote` inspection, and `git checkout-index` explicitly. Read-only `dd if=...` input remains allowed when no computed output target can be hidden.
- Made source-dispatch tests use the current Bun executable when they run with an isolated home directory.

## [0.7.1] - 2026-08-27

### Added

- Added a minified Bun runtime bundle for Linux, Windows, and Intel macOS.
- Added a platform-neutral library bundle and TypeScript declarations for package imports.
- Added runtime-selecting launchers and Pi adapter support for native and portable installations.

### Changed

- Moved the Apple Silicon bytecode executable into the optional `@seanmozeik/tripwire-darwin-arm64` package.
- Removed the operating system and CPU restrictions from the main package.
- Updated host installers to write the direct native executable path when it is available.

## [0.7.0] - 2026-08-27

### Added

- Added native Pi and Oh My Pi extensions with batched multi-file policy checks.
- Added Betterleaks 1.5.0 or later as the configurable post-tool secret scanner.
- Added Cursor Agent hook support.
- Added the MIT license and complete registry metadata.

### Changed

- Updated the build to [Bun 1.4](https://bun.com/blog/bun-v1.4). The package contains one bytecode executable for Darwin arm64 and a separate bundled Pi adapter. Live hooks point directly to the executable.
- Updated Effect and Platform Bun to [4.0.0-rc.112](https://github.com/Effect-TS/effect/releases/tag/effect%404.0.0-rc.112). `Effect.try` error channels use `Data.TaggedError`, and the CLI post-tool flag has an explicit `Flag.withDefault(false)` value.
- Pinned [TypeScript 7.0.2](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/) in strict mode. Bun globals now come from `bun-types` instead of `@types/bun`. The compiler config keeps explicit Bun types and output exclusions.
- Updated Oxlint to [1.80.0](https://github.com/oxc-project/oxc/releases/tag/oxlint_v1.80.0), Oxfmt to 0.65.0, and Effect TSGo to 0.38.0. The lint command no longer passes a separate TypeScript config. The project composes de-clank 0.1.7 core and Effect configs with its local rules.
- Moved package-manager, search-tool, branch, and commit preferences from source rules to personal config.
- Restricted registry installation to Darwin arm64. Other systems build from source.
- Added local format checking and one `verify` command for all release gates.

### Fixed

- Isolated rule failures so one thrown rule does not suppress later policy decisions.
- Distinguished missing personal config from invalid, unreadable, and unknown config values.
- Kept post-tool secret scanning active when personal config cannot load.
- Denied unsupported PowerShell pre-tool calls and scanned PowerShell post-tool output.
- Closed compound-shell, negation, protected-path symlink, bypass-marker, and tar-listing policy gaps.
- Made scanner failures return a post-tool denial without exposing scanned data or raw scanner errors.
- Made host settings replacement atomic while preserving file modes, unknown fields, unrelated TOML bytes, and existing config symlinks.

## [0.6.7] - 2026-07-29

### Changed

- Updated the Effect and TypeScript development toolchain.

## [0.6.6] - 2026-06-22

### Added

- Added Tripwire feature documentation and usage examples.

### Fixed

- Added a policy check for ripgrep `-r` flag misuse.

## [0.6.5] - 2026-06-08

### Fixed

- Corrected the ripgrep `-r` flag description.

## [0.6.4] - 2026-06-07

### Fixed

- Made invalid config fail loudly instead of selecting defaults.

## [0.6.3] - 2026-06-07

### Fixed

- Split newline shell statements without changing quoted text.

## [0.6.2] - 2026-06-05

### Added

- Added grep flag normalization, sensitive-path checks, privilege-escalation checks, and `poke run` wrapper inspection.

### Changed

- Normalized shell command heads to executable base names.

## [0.5.3] - 2026-05-26

### Fixed

- Corrected hook path resolution for script and bundled execution.

## [0.5.2] - 2026-05-26

### Changed

- Resolved the dispatcher path at CLI runtime.

## [0.5.1] - 2026-05-24

### Fixed

- Kept heredoc content visible to bypass-marker checks.

## [0.5.0] - 2026-05-22

### Added

- Added inline `sh -c` and `bash -c` analysis, quote-aware command substitutions, heredoc handling, and `source` command denial.

### Fixed

- Corrected quote, backtick, command-substitution, and heredoc boundary handling.

## [0.4.1] - 2026-05-17

### Added

- Added safety checks for commands executed through `fd -x` and `find -exec`.

## [0.4.0] - 2026-05-15

### Added

- Added synchronous rule execution and flag-value matching.

## [0.2.0] - 2026-05-10

### Added

- Added the `install` command for Claude Code, Pi, and Codex.

### Changed

- Migrated CLI argument parsing to Effect CLI.

## [0.1.0] - 2026-05-10

### Added

- Added JSON configuration and Git policy checks.

### Fixed

- Preserved pipe and redirect operators during shell parsing.
