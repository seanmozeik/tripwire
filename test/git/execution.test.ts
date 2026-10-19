import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { analyzeBash } from '../../src/lib/bash';
import type { GitConfig } from '../../src/lib/config';
import type { DecisionKind } from '../../src/lib/decision';
import { bashGit } from '../../src/rules/bash-git';
import { type AliasLookup, createAliasLookup } from '../../src/rules/git/alias';
import {
  GIT_HELP_COMMANDS,
  UNLISTED_COMMANDS,
  isCoreCommand,
} from '../../src/rules/git/core-commands';

// Tests for the program-execution gate of the Git rules. Every case builds a
// real temporary repository with synthetic names and only passes the hostile
// command string to the analyzer. Nothing here runs a hostile command.

const roots: string[] = [];

const runGit = (cwd: string, ...args: readonly string[]): string => {
  const result = Bun.spawnSync(['git', ...args], {
    cwd,
    stdout: 'pipe',
    stderr: 'pipe',
    env: {
      PATH: process.env['PATH'] ?? '',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    },
  });

  if (result.exitCode !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${result.stderr.toString()}`);
  }

  return result.stdout.toString().trim();
};

const makeRepo = (): string => {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-exec-')));
  roots.push(top);
  const dir = path.join(top, 'work');
  mkdirSync(dir);
  runGit(dir, 'init', '--initial-branch=main');
  writeFileSync(path.join(dir, 'alpha.txt'), 'alpha\n');
  runGit(dir, 'add', 'alpha.txt');
  runGit(
    dir,
    '-c',
    'user.name=Fixture',
    '-c',
    'user.email=f@example.invalid',
    'commit',
    '-m',
    'chore: seed',
  );

  return dir;
};

bunTest.afterAll(() => {
  for (const root of roots) {
    rmSync(root, { recursive: true, force: true });
  }
});

const policy: GitConfig = { protectedBranches: ['main'], enforceConventionalCommits: true };

const decide = (command: string, dir: string, aliasLookup = createAliasLookup()) =>
  bashGit(analyzeBash(command, { cwd: dir }), policy, {}, { tempRoots: [], aliasLookup });

const unknownLookup: AliasLookup = () => ({ kind: 'unknown' });

const GLOBAL_ALIASES: ReadonlyMap<string, string> = new Map([
  ['co', 'checkout'],
  ['wip', 'push --force'],
]);

const globalLookup: AliasLookup = (_directory, name) => {
  const expansion = GLOBAL_ALIASES.get(name);

  return expansion === undefined ? { kind: 'none' } : { kind: 'alias', expansion };
};

const COMMAND_NAME = /^ {3}(?<name>\S+)\s/gmu;

const commandNames = (text: string): string[] =>
  [...text.matchAll(COMMAND_NAME)].map((match) => match.groups?.['name'] ?? '');

const kinds = (commands: readonly string[], dir: string) =>
  commands.map((command) => [command, decide(command, dir).kind] as const);

const expectKind = (commands: readonly string[], kind: DecisionKind, dir: string): void => {
  for (const [command, actual] of kinds(commands, dir)) {
    bunTest.expect(actual, command).toBe(kind);
  }
};

const expectNotDeny = (commands: readonly string[], dir: string): void => {
  for (const [command, actual] of kinds(commands, dir)) {
    bunTest.expect(actual, command).not.toBe('deny');
  }
};

bunTest.describe('G1 git aliases', () => {
  bunTest.test('denies an alias defined on the command line or in the environment', () => {
    const dir = makeRepo();

    expectKind(
      [
        "git -c alias.nuke='reset --hard' nuke",
        "git -c alias.x='!rm -rf ~/x' x",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!rm -rf x' git x",
        'git --config-env=alias.x=VAR x',
        'git --config-env alias.x=VAR x',
        "git -calias.x='!id' x",
        "git -c ALIAS.status='!id' status",
        'GIT_CONFIG_PARAMETERS="\'alias.x=!id\'" git x',
      ],
      'deny',
      dir,
    );
  });

  bunTest.test('classifies an alias from repository configuration by its expansion', () => {
    const dir = makeRepo();
    runGit(dir, 'config', 'alias.lg', 'log --oneline');
    runGit(dir, 'config', 'alias.st', 'status --short');
    runGit(dir, 'config', 'alias.nuke', 'push --force origin main');
    runGit(dir, 'config', 'alias.sh', '!rm -rf x');
    runGit(dir, 'config', 'alias.loop-a', 'loop-b');
    runGit(dir, 'config', 'alias.loop-b', 'loop-a');
    runGit(dir, 'config', 'alias.flag', '-c core.fsmonitor=x status');
    runGit(dir, 'config', 'alias.quote', 'log --format="%h %s"');
    runGit(dir, 'config', 'alias.badquote', 'log --format="%h');
    runGit(dir, 'config', 'alias.alias-fm', '-c user.name=x status');
    runGit(dir, 'config', 'alias.ext', 'ext-thing');

    expectKind(['git lg', 'git lg -3', 'git st', 'git quote -1'], 'allow', dir);

    expectKind(
      [
        'git nuke',
        'git sh',
        'git loop-a',
        'git flag',
        'git badquote',
        'git alias-fm',
        'git ext',
        'git unknownthing',
      ],
      'deny',
      dir,
    );
  });

  bunTest.test('denies an unknown, non-alias name with a clear message', () => {
    const dir = makeRepo();
    const decision = decide('git frobnicate --now', dir);
    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.rule).toBe('git-unknown-subcommand');
    bunTest.expect(decision.message).toContain('external `git-frobnicate`');
  });

  bunTest.test('fails closed when the lookup cannot answer', () => {
    const dir = makeRepo();
    bunTest.expect(decide('git lg', dir, unknownLookup).kind).toBe('deny');
    bunTest.expect(decide('git -C /nonexistent/dir lg', dir).kind).toBe('deny');
    bunTest.expect(decide('git --git-dir=.git lg', dir).kind).toBe('deny');
  });

  bunTest.test('uses an injected lookup for global aliases', () => {
    const dir = makeRepo();

    bunTest.expect(decide('git co -b topic', dir, globalLookup).kind).toBe('allow');
    bunTest.expect(decide('git wip', dir, globalLookup).kind).toBe('deny');
  });

  bunTest.test('keeps core commands and plain reads allowed', () => {
    const dir = makeRepo();

    expectKind(
      [
        'git status',
        'git log --oneline -5',
        'git diff HEAD',
        'git show HEAD',
        'git ls-files',
        'git rev-parse HEAD',
        'git blame alpha.txt',
        'git branch --list',
        'git remote -v',
        'git for-each-ref',
        'git merge-tree HEAD HEAD',
      ],
      'allow',
      dir,
    );
  });

  bunTest.test(
    'keeps the core command list current with the help fixture and installed Git',
    () => {
      const fixture = readFileSync(path.join(import.meta.dir, '../fixtures/git-help.txt'), 'utf8');

      const names = commandNames(fixture);
      bunTest.expect(names.length).toBeGreaterThan(100);
      bunTest.expect(names.filter((name) => !isCoreCommand(name))).toEqual([]);
      bunTest.expect(new Set(GIT_HELP_COMMANDS)).toEqual(new Set(names));
      bunTest.expect(UNLISTED_COMMANDS.every((name) => !names.includes(name))).toBe(true);

      const installed = Bun.spawnSync(['git', 'help', '-a'], {
        stdout: 'pipe',
        stderr: 'ignore',
        env: {
          PATH: process.env['PATH'] ?? '/usr/bin:/bin',
          HOME: '/nonexistent',
          GIT_CONFIG_GLOBAL: '/dev/null',
          GIT_CONFIG_NOSYSTEM: '1',
        },
      });

      const installedText = installed.stdout.toString().split(/^User-facing/mu)[0] ?? '';

      const installedNames = commandNames(installedText);

      // A failure here means a newer Git added a command: regenerate the fixture
      // with `git help -a` in a clean environment and extend the list.
      bunTest.expect(installedNames.filter((name) => !isCoreCommand(name))).toEqual([]);
    },
  );
});

bunTest.describe('G2 fetch and pull', () => {
  bunTest.test('denies program, helper, forced and local-branch fetches', () => {
    const dir = makeRepo();

    expectKind(
      [
        "git fetch --upload-pack='sh -c id' origin",
        "git fetch --upload-pack 'sh -c id' origin",
        "git fetch --upl='sh -c id' origin",
        "git fetch 'ext::sh -c id'",
        'git fetch fd::3 main',
        'git fetch origin +main:main',
        'git fetch . +pb:feat --update-head-ok',
        'git fetch . pb:feat -u',
        'git fetch -u . pb:feat',
        "git fetch --prune origin 'refs/heads/*:refs/heads/*'",
        "git fetch origin 'refs/heads/*:refs/heads/*'",
        'git fetch origin main:main',
        'git fetch origin pull/7/head:pr-7',
        'git fetch --prune origin main',
        'git fetch -p origin main',
        'git fetch --output=out.txt origin',
        'git fetch --refmap= origin main',
        'git fetch --force origin main:refs/remotes/origin/main',
        'git fetch origin $BRANCH',
        'git fetch --upload-pack=x',
        'git fetch --exec=x origin',
      ],
      'deny',
      dir,
    );
  });

  bunTest.test('allows ordinary fetches', () => {
    const dir = makeRepo();

    expectKind(
      [
        'git fetch',
        'git fetch origin',
        'git fetch origin main',
        'git fetch --all',
        'git fetch --tags',
        'git fetch --prune',
        'git fetch --prune origin',
        'git fetch -p',
        'git fetch --depth 1 origin main',
        'git fetch --depth=1 origin main',
        'git fetch origin refs/heads/main:refs/remotes/origin/main',
        "git fetch origin 'refs/heads/*:refs/remotes/origin/*'",
        "git fetch origin 'refs/tags/*:refs/tags/*'",
        'git fetch --jobs 4 --all',
        'git fetch --recurse-submodules=no origin',
      ],
      'allow',
      dir,
    );
  });

  bunTest.test('denies unsafe pull forms and keeps ordinary pulls allowed', () => {
    const dir = makeRepo();

    expectKind(
      [
        'git pull origin +main:main',
        'git pull origin main:main',
        "git pull --upload-pack='sh -c id' origin",
        'git pull --update-head-ok',
        'git pull --rebase=interactive',
        'git pull --edit',
        "git pull 'ext::sh -c id' main",
        'git pull --prune origin main',
      ],
      'deny',
      dir,
    );

    expectKind(
      [
        'git pull',
        'git pull origin main',
        'git pull --no-rebase',
        'git pull --ff-only',
        'git pull --no-edit -s ort origin main',
        'git pull -Xours',
      ],
      'allow',
      dir,
    );

    bunTest.expect(decide('git pull -s custom origin main', dir).kind).toBe('ask');
    bunTest.expect(decide('git pull --rebase', dir).kind).toBe('ask');
  });

  bunTest.test('denies programs and helpers on other transport commands', () => {
    const dir = makeRepo();

    expectKind(
      [
        "git clone --upload-pack='sh -c id' https://example.invalid/r.git d",
        "git clone -u 'sh -c id' https://example.invalid/r.git d",
        "git clone 'ext::sh -c id' d",
        'git clone --template=/tmp/hooks https://example.invalid/r.git d',
        'git clone -c core.fsmonitor=x https://example.invalid/r.git d',
        'git clone --config core.sshCommand=x https://example.invalid/r.git d',
        'git clone -ccore.hooksPath=/tmp/h https://example.invalid/r.git d',
        "git ls-remote --upload-pack='sh -c id' origin",
        "git ls-remote 'ext::sh -c id'",
        "git ls-remote --exec='sh -c id' origin",
        "git remote add up 'ext::sh -c id'",
        "git remote set-url origin 'ext::sh -c id'",
        'git remote add up fd::4',
        "git submodule update --upload-pack='sh -c id'",
        "git push --receive-pack='sh -c id' origin topic",
        "git push --exec='sh -c id' origin topic",
        "git push 'ext::sh -c id' topic",
        "git archive --remote=origin --exec='sh -c id' HEAD",
        "git archive --remote='ext::sh -c id' HEAD",
        'git init --template=/tmp/hooks',
        'git ls-remote $REMOTE',
      ],
      'deny',
      dir,
    );

    expectNotDeny(
      [
        'git ls-remote origin',
        'git ls-remote --heads origin',
        'git clone https://example.invalid/r.git d',
        'git clone -b main --depth 1 https://example.invalid/r.git d',
        'git clone -c user.name=Fixture https://example.invalid/r.git d',
        'git remote add up https://example.invalid/r.git',
        'git archive --format=tar HEAD',
        'git archive -o out.tar HEAD',
        'git init',
        'git push origin topic',
        'git submodule status',
      ],
      dir,
    );
  });
});

bunTest.describe('G3 program settings on every command', () => {
  const hostile = [
    'git -c core.fsmonitor=./x status',
    'git -c core.hooksPath=/tmp/h commit -m "feat: x"',
    'git -c core.sshCommand=x fetch',
    'git -c core.pager=x log',
    'git -c diff.external=x diff',
    'git -c include.path=/tmp/x status',
    'git -c core.askPass=x fetch',
    "git -c credential.helper='!x' fetch",
    'git -c url.ext::x.insteadOf=y fetch',
    'git -c protocol.ext.allow=always fetch origin',
    "git -c gpg.program=x commit -m 'feat: x'",
    'git -c filter.f.smudge=x checkout -b topic',
    'git -c core.worktree=/tmp status',
    'git -c core.fsmonitor=true status',
    'git -c core.hooksPath=/tmp/h log',
    'git --config-env=core.fsmonitor=VAR status',
    'git --config-env core.sshCommand=VAR log',
    'GIT_SSH_COMMAND=x git fetch',
    'GIT_SSH=x git fetch',
    'GIT_EXTERNAL_DIFF=x git diff',
    'GIT_ASKPASS=x git status',
    "GIT_PAGER='sh -c id' git log",
    'GIT_EXEC_PATH=/tmp git status',
    'GIT_PROXY_COMMAND=x git fetch',
    'GIT_ALLOW_PROTOCOL=ext git fetch',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=x git status',
    'GIT_CONFIG_GLOBAL=/tmp/evil git status',
    'GIT_TRACE=/tmp/trace.log git status',
    'git --exec-path=/tmp status',
    'PATH=/tmp:$PATH git fetch origin',
    'export GIT_SSH_COMMAND=x; git fetch',
  ];

  bunTest.test('denies hostile settings for read commands and ordinary mutations', () => {
    const dir = makeRepo();
    expectKind(hostile, 'deny', dir);
  });

  bunTest.test('keeps ordinary settings allowed', () => {
    const dir = makeRepo();
    writeFileSync(path.join(dir, 'beta.txt'), 'beta\n');
    runGit(dir, 'add', 'beta.txt');

    expectKind(
      [
        'git -c user.name=Fixture -c user.email=f@example.invalid log -1',
        "git -c user.name=Fixture -c user.email=f@example.invalid commit -m 'feat: add beta'",
        'git -c core.editor=true status',
        'git -c color.ui=always status',
        'git -c core.quotepath=off diff',
        'git -c advice.detachedHead=false status',
        'git -c core.fsmonitor=false status',
        'git -c core.hooksPath=/dev/null status',
        'git -c diff.renames=true diff',
        'git -c pull.rebase=true status',
        'git -c push.default=simple status',
        'GIT_PAGER=cat git log -1',
        'PAGER=cat git log -1',
        'GIT_TRACE=1 git status',
        'GIT_TERMINAL_PROMPT=0 git status',
        'GIT_CONFIG_NOSYSTEM=1 git status',
        'GIT_CONFIG_GLOBAL=/dev/null git status',
        'git -C . status',
        'git --no-pager log -1',
        'git --exec-path',
      ],
      'allow',
      dir,
    );
  });
});

bunTest.describe('G4 editor programs', () => {
  const editors = [
    "GIT_EDITOR='sh -c id'",
    "GIT_SEQUENCE_EDITOR='sh -c id'",
    'VISUAL=vim',
    'EDITOR=vim',
  ];

  const commands = [
    'git commit -m x -e',
    'git commit -m x --edit',
    'git commit -m x --amend',
    'git commit -m x',
    'git commit --fixup=reword:HEAD',
    'git tag -a v1 -m x',
    'git tag -a v1',
    'git merge feat --edit',
    'git merge feat',
    'git rebase main',
    'git rebase -i main',
    'git revert HEAD',
    'git cherry-pick -e HEAD',
    'git notes edit',
    'git config -e',
    'git add -p',
    'git add -i',
    'git add -e',
    'git pull',
    'git branch --edit-description',
  ];

  bunTest.test('denies a non-neutral editor for every editor command', () => {
    const dir = makeRepo();

    for (const editor of editors) {
      expectKind(
        commands.map((command) => `${editor} ${command}`),
        'deny',
        dir,
      );
    }

    expectKind(
      [
        "git -c core.editor='sh -c id' commit -m x -e",
        "git -c sequence.editor='sh -c id' rebase -i main",
        "git -c core.editor='sh -c id' tag -a v1 -m x",
        'git --config-env=core.editor=UNRESOLVED merge feat',
        "export GIT_EDITOR='sh -c id'; git commit -m x -e",
        'GIT_EDITOR=$EDITOR_PROGRAM git commit -m x -e',
      ],
      'deny',
      dir,
    );
  });

  bunTest.test('treats only true, a colon and an empty value as neutral', () => {
    const dir = makeRepo();

    expectKind(
      [
        'GIT_EDITOR=/usr/bin/true git commit -m x -e',
        "GIT_EDITOR='true; id' git commit -m x -e",
        'GIT_EDITOR=/bin/sh git commit -m x -e',
      ],
      'deny',
      dir,
    );

    expectNotDeny(
      [
        'GIT_EDITOR=true git commit -m "feat: x" -e',
        'GIT_EDITOR=: git commit -m "feat: x" --edit',
        'GIT_EDITOR=true git merge --no-edit feat',
        'GIT_SEQUENCE_EDITOR=true git rebase --continue',
        'GIT_EDITOR=true git notes edit',
        "git -c core.editor=true commit -m 'feat: x' -e",
        'GIT_EDITOR=true git tag -a v1 -m x',
      ],
      dir,
    );
  });

  bunTest.test('ignores editor variables for commands that cannot start an editor', () => {
    const dir = makeRepo();

    expectKind(
      ["GIT_EDITOR='sh -c id' git status", 'EDITOR=vim git log -1', 'VISUAL=vim git diff'],
      'allow',
      dir,
    );
  });
});

bunTest.describe('G5 other program-execution knobs', () => {
  bunTest.test('denies tools, drivers, pagers, viewers and servers', () => {
    const dir = makeRepo();

    expectKind(
      [
        'git difftool',
        'git difftool -x ./x',
        'git difftool --extcmd=./x',
        'git difftool --tool=vimdiff',
        'git mergetool',
        'git mergetool --tool=x',
        'git diff --ext-diff',
        'git diff --textconv',
        'git log -p --ext-diff',
        'git show --textconv HEAD',
        'git blame --textconv alpha.txt',
        'git cat-file --textconv HEAD:alpha.txt',
        'git cat-file --filters HEAD:alpha.txt',
        'git grep -O foo',
        'git grep -Ovim foo',
        'git grep -nO foo',
        'git grep --open-files-in-pager=vim foo',
        'git grep --open-files-in-pager foo',
        'git log --output=out.txt',
        'git log --out=out.txt',
        'git diff --output out.txt',
        'git show --output=out.txt HEAD',
        'git bisect run ./check.sh',
        'git bisect visualize',
        'git bisect view',
        'git submodule foreach "id"',
        'git submodule foreach --recursive id',
        'git filter-branch --env-filter id',
        'git send-email --to=x@example.invalid a.patch',
        'git credential fill',
        'git credential-store get',
        'git daemon',
        'git instaweb',
        'git gui',
        'git citool',
        'git gitk',
        'git web--browse x',
        'git help --web',
        'git help -w status',
        'git help --info status',
        'git help --format=web status',
        'git gitweb',
        'git for-each-repo --config=x status',
        'git merge-index ./x -a',
        'git scalar clone x',
        'git maintenance start',
        'git maintenance register',
        'git var -l',
        'git var GIT_SSH_COMMAND',
        'git var',
        'git var GIT_AUTHOR_IDENT GIT_PAGER -l',
        'git config --list',
        'git config -l',
        'git config --local --list',
        'git config --get-regexp alias',
        'git config --get-regexp ".*"',
        'git config --show-origin',
        'git config --show-origin --list',
        'git config --get credential.helper',
        'git config --get http.extraheader',
        'git config --get-all remote.origin.token',
        'git config --unset user.name',
        'git config --add remote.origin.fetch x',
      ],
      'deny',
      dir,
    );
  });

  bunTest.test('keeps the allowed neighbours allowed', () => {
    const dir = makeRepo();

    expectKind(
      [
        'git diff --no-ext-diff',
        'git diff --stat',
        'git log --stat -3',
        'git log --format="%h %s" -3',
        'git log --output-indicator-new=+ -p',
        'git show --stat HEAD',
        'git grep -n alpha',
        'git grep -i -e alpha -- alpha.txt',
        'git grep -c alpha',
        'git submodule status',
        'git help -a',
        'git help --all',
        'git help -g',
        'git help status',
        'git var GIT_AUTHOR_IDENT',
        'git var GIT_COMMITTER_IDENT GIT_EDITOR',
        'git var GIT_PAGER',
        'git var GIT_DEFAULT_BRANCH',
        'git config --get user.name',
        'git config user.name',
        'git config --get remote.origin.url',
        'git config --show-origin --get user.name',
        'git config --get-all user.email',
        'git blame alpha.txt',
        'git cat-file -p HEAD',
        'git ls-files',
        'git rev-parse HEAD',
      ],
      'allow',
      dir,
    );
  });

  bunTest.test('lets plain bisect steps through with an advisory', () => {
    const dir = makeRepo();

    expectNotDeny(
      [
        'git maintenance run',
        'git bisect start',
        'git bisect good',
        'git bisect bad',
        'git bisect reset',
        'git bisect log',
      ],
      dir,
    );
  });

  bunTest.test('keeps rebase --exec and worktree add behind an approval', () => {
    const dir = makeRepo();

    expectKind(['git rebase --exec ./check.sh main', 'git rebase -x ./check.sh main'], 'ask', dir);
    bunTest.expect(decide('git worktree add ../other', dir).kind).toBe('ask');
    bunTest.expect(decide('git hook run pre-commit', dir).kind).toBe('ask');
  });
});
