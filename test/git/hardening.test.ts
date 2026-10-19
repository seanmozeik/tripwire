import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { analyzeBash } from '../../src/lib/bash';
import type { GitConfig } from '../../src/lib/config';
import type { RuleActions } from '../../src/lib/rule-actions';
import { bashGit } from '../../src/rules/bash-git';

// Regression tests for the adversarial review of the state-aware Git rules.
// Each case builds a real repository with synthetic names, and only passes the
// hostile command string to the analyzer. Nothing here runs a hostile command.

const roots: string[] = [];

const runGit = (cwd: string, ...args: readonly string[]): string => {
  const result = Bun.spawnSync(
    [
      'git',
      '-c',
      'user.name=Fixture Author',
      '-c',
      'user.email=fixture@example.invalid',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'init.defaultBranch=main',
      ...args,
    ],
    { cwd, stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env['PATH'] ?? '' } },
  );

  if (result.exitCode !== 0 && !args.includes('merge')) {
    throw new Error(`git ${args.join(' ')} failed: ${result.stderr.toString()}`);
  }

  return result.stdout.toString().trim();
};

const write = (dir: string, name: string, text: string): void => {
  mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  writeFileSync(path.join(dir, name), text);
};

const commit = (dir: string, name: string, text: string): void => {
  write(dir, name, text);
  runGit(dir, 'add', name);
  runGit(dir, 'commit', '-m', `chore: update ${name}`);
};

const scratchRoot = (): string => {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-harden-')));
  roots.push(top);

  return top;
};

// `main` is pushed to a bare remote; the checked-out branch is `topic`, one
// unpushed commit ahead of `main`.
const makeRepo = (): { readonly dir: string; readonly top: string } => {
  const top = scratchRoot();
  const remote = path.join(top, 'remote.git');
  const dir = path.join(top, 'work');
  mkdirSync(remote);
  mkdirSync(dir);
  runGit(remote, 'init', '--bare', '--initial-branch=main');
  runGit(dir, 'init', '--initial-branch=main');
  runGit(dir, 'remote', 'add', 'origin', remote);
  commit(dir, 'alpha.txt', 'alpha one\n');
  commit(dir, 'beta.txt', 'beta one\n');
  runGit(dir, 'push', '--set-upstream', 'origin', 'main');
  runGit(dir, 'checkout', '-b', 'topic');
  commit(dir, 'gamma.txt', 'gamma one\n');

  return { dir, top };
};

bunTest.afterAll(() => {
  for (const root of roots) {
    rmSync(root, { recursive: true, force: true });
  }
});

const policy: GitConfig = { protectedBranches: ['main'], enforceConventionalCommits: true };

const decide = (
  command: string,
  cwd: string,
  options: { readonly actions?: RuleActions; readonly tempRoots?: readonly string[] } = {},
) =>
  bashGit(analyzeBash(command, { cwd }), policy, options.actions ?? {}, {
    tempRoots: options.tempRoots ?? [],
  });

const expectNot = (kind: string, commands: readonly string[], dir: string): void => {
  for (const command of commands) {
    bunTest.expect(decide(command, dir).kind, command).not.toBe(kind);
  }
};

bunTest.describe('A1 case-folded branch names', () => {
  bunTest.test('denies a protected branch under any case', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', 'origin', 'topic');
    runGit(dir, 'checkout', 'main');

    for (const name of ['MAIN', 'Main', 'mAiN']) {
      bunTest.expect(decide(`git branch -D ${name}`, dir).kind, name).toBe('deny');
      bunTest.expect(decide(`git branch -d ${name}`, dir).kind, name).toBe('deny');
    }
  });

  bunTest.test('denies the checked-out branch under another case', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', '-b', 'feat');
    runGit(dir, 'push', 'origin', 'feat');
    bunTest.expect(decide('git branch -D FEAT', dir).kind).toBe('deny');
    bunTest.expect(decide('git branch -D Feat', dir).kind).toBe('deny');
  });

  bunTest.test('requires the exact ref name and still allows the exact name', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    runGit(dir, 'branch', 'Side', 'main');
    bunTest.expect(decide('git branch -D SIDE', dir).kind).toBe('deny');
    bunTest.expect(decide('git branch -D Side', dir).kind).toBe('allow');
  });
});

bunTest.describe('A2 hidden local edits', () => {
  const guarded = [
    'git reset --hard',
    'git checkout -- .',
    'git checkout .',
    'git restore .',
    'git checkout -- alpha.txt',
    'git restore alpha.txt',
  ];

  bunTest.test.each([['--assume-unchanged'], ['--skip-worktree']])(
    'treats update-index %s with an edit as dirty',
    (flag) => {
      const { dir } = makeRepo();
      runGit(dir, 'update-index', flag, 'alpha.txt');
      write(dir, 'alpha.txt', 'alpha edited\n');
      bunTest.expect(runGit(dir, 'status', '--porcelain')).toBe('');

      for (const command of guarded) {
        bunTest.expect(decide(command, dir).kind, command).toBe('deny');
      }
    },
  );

  bunTest.test('still allows a clean tree without markers', () => {
    const { dir } = makeRepo();

    for (const command of guarded) {
      bunTest.expect(decide(command, dir).kind, command).toBe('allow');
    }
  });
});

bunTest.describe('A3 index writers make the probe stale', () => {
  bunTest.test('denies a reset or restore after git add stages an untracked file', () => {
    const { dir } = makeRepo();
    write(dir, 'fresh.txt', 'unsaved work\n');
    bunTest.expect(decide('git reset --hard', dir).kind).toBe('allow');

    expectNot(
      'allow',
      [
        'git add fresh.txt && git reset --hard',
        'git add -A; git reset --hard',
        'git add fresh.txt && git restore --source=HEAD --staged --worktree fresh.txt',
        'git add fresh.txt && git checkout HEAD -- fresh.txt',
        'git mv alpha.txt moved.txt && git reset --hard',
      ],
      dir,
    );
  });

  bunTest.test('denies a reset after a commit that moves HEAD', () => {
    const { dir } = makeRepo();
    runGit(dir, 'branch', 'keep');
    write(dir, 'extra.txt', 'extra\n');
    bunTest
      .expect(
        decide('git add extra.txt && git commit -m "feat: x" && git reset --hard HEAD~1', dir).kind,
      )
      .toBe('deny');
  });

  bunTest.test('denies a branch delete after a fetch that can prune remote refs', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', 'origin', 'topic');
    runGit(dir, 'checkout', 'main');
    bunTest.expect(decide('git fetch && git branch -D topic', dir).kind).toBe('allow');
    bunTest.expect(decide('git fetch --prune && git branch -D topic', dir).kind).toBe('deny');
    bunTest
      .expect(
        decide('git fetch origin +refs/heads/*:refs/remotes/origin/* && git branch -D topic', dir)
          .kind,
      )
      .toBe('deny');
  });
});

// A repository whose `other` branch tracks `u.txt` and `d/x.txt`, with `topic`
// checked out and a spare ref that keeps the old HEAD reachable.
const makeOverwriteRepo = (): string => {
  const { dir } = makeRepo();
  runGit(dir, 'branch', 'keep');
  runGit(dir, 'checkout', '-b', 'other', 'main');
  commit(dir, 'u.txt', 'tracked on other\n');
  commit(dir, 'd/x.txt', 'tracked nested\n');
  runGit(dir, 'checkout', 'topic');

  return dir;
};

bunTest.describe('A4 untracked files the source would overwrite', () => {
  bunTest.test('denies copying a path that is untracked locally', () => {
    const dir = makeOverwriteRepo();
    write(dir, 'u.txt', 'local only\n');

    for (const command of [
      'git checkout other -- u.txt',
      'git checkout other -- .',
      'git restore --source=other u.txt',
      'git restore -s other --worktree u.txt',
      'git reset --hard other',
    ]) {
      bunTest.expect(decide(command, dir).kind, command).toBe('deny');
    }
  });

  bunTest.test('denies an ignored local file and a file-over-directory block', () => {
    const dir = makeOverwriteRepo();
    write(dir, '.git/info/exclude', 'u.txt\n');
    write(dir, 'u.txt', 'ignored local\n');
    bunTest.expect(decide('git reset --hard other', dir).kind).toBe('deny');
    rmSync(path.join(dir, 'u.txt'));
    write(dir, 'd', 'a file where the other side has a directory\n');
    bunTest.expect(decide('git checkout other -- .', dir).kind).toBe('deny');
  });

  bunTest.test('allows the same commands when nothing would be overwritten', () => {
    const dir = makeOverwriteRepo();
    bunTest.expect(decide('git checkout other -- u.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git restore --source=other u.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git reset --hard other', dir).kind).toBe('allow');
  });

  bunTest.test('denies a hard reset to HEAD over a path removed from the index', () => {
    const { dir } = makeRepo();
    runGit(dir, 'rm', '--cached', 'alpha.txt');
    runGit(dir, 'commit', '-m', 'chore: untrack alpha');
    runGit(dir, 'reset', '--soft', 'HEAD~1');
    write(dir, 'alpha.txt', 'edited, now untracked in the index\n');
    bunTest.expect(decide('git reset --hard', dir).kind).toBe('deny');
    bunTest.expect(decide('git checkout HEAD -- alpha.txt', dir).kind).toBe('deny');
  });
});

// `alpha.txt` and `sub/c.txt` are unmerged; `gamma.txt` and `sub/d.txt` hold
// unrelated local edits.
const makeConflictRepo = (): string => {
  const { dir } = makeRepo();
  commit(dir, 'sub/c.txt', 'c base\n');
  commit(dir, 'sub/d.txt', 'd base\n');
  runGit(dir, 'checkout', '-b', 'side', 'topic');
  commit(dir, 'alpha.txt', 'alpha side\n');
  commit(dir, 'sub/c.txt', 'c side\n');
  runGit(dir, 'checkout', 'topic');
  commit(dir, 'alpha.txt', 'alpha topic\n');
  commit(dir, 'sub/c.txt', 'c topic\n');
  runGit(dir, 'merge', 'side');
  write(dir, 'gamma.txt', 'gamma edited\n');
  write(dir, 'sub/d.txt', 'd edited\n');

  return dir;
};

bunTest.describe('A5 conflict side applies to single unmerged files', () => {
  bunTest.test('allows a literal unmerged file', () => {
    const dir = makeConflictRepo();
    bunTest.expect(decide('git checkout --ours -- alpha.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git checkout --theirs -- ./sub/c.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git restore --ours alpha.txt sub/c.txt', dir).kind).toBe('allow');
  });

  bunTest.test('denies directory pathspecs that also revert dirty files', () => {
    const dir = makeConflictRepo();

    for (const command of [
      'git checkout --ours -- .',
      'git checkout --ours -- sub',
      'git checkout --theirs -- sub/',
      'git restore --ours .',
      'git restore --theirs sub',
      'git checkout --ours -- "*.txt"',
    ]) {
      bunTest.expect(decide(command, dir).kind, command).toBe('deny');
    }
  });
});

const hostileEnvironment = [
  'GIT_EXEC_PATH=/opt/x',
  'LD_PRELOAD=/opt/x.so',
  'LD_LIBRARY_PATH=/opt/x',
  'DYLD_INSERT_LIBRARIES=/opt/x',
  'DYLD_LIBRARY_PATH=/opt/x',
  'GIT_SSH_COMMAND=id',
  'GIT_SSH=/opt/x',
  'GIT_EXTERNAL_DIFF=id',
  'GIT_PAGER=id',
  'PAGER=id',
  'GIT_ASKPASS=/opt/x',
  'GIT_PROXY_COMMAND=id',
  'GIT_TEMPLATE_DIR=/opt/x',
  'GIT_TRACE=/opt/x/out',
  'GIT_TRACE2_EVENT=/opt/x/out',
  'GIT_CONFIG_COUNT=1',
  'GIT_CONFIG_PARAMETERS=x',
  'GIT_CONFIG_GLOBAL=/opt/x',
  'HOME=/opt/x',
  'PATH=/opt/x:/usr/bin',
];

const hostileConfig = [
  'core.fsmonitor=./evil',
  'core.hooksPath=/opt/hooks',
  'core.pager=id',
  'core.sshCommand=id',
  'core.editor=./evil',
  'core.askPass=/opt/x',
  'diff.external=id',
  'credential.helper=id',
  'alias.x=!id',
  'include.path=/opt/x.cfg',
  'includeIf.gitdir:/work/.path=/opt/x.cfg',
];

bunTest.describe('A6 program-naming settings void the state-aware allows', () => {
  bunTest.test.each(hostileEnvironment)('denies %s on a hard reset', (assignment) => {
    const { dir } = makeRepo();
    bunTest.expect(decide(`${assignment} git reset --hard`, dir).kind).toBe('deny');
  });

  bunTest.test.each(hostileConfig)('denies -c %s on every state-aware allow', (setting) => {
    const { dir } = makeRepo();
    runGit(dir, 'branch', 'keep');
    const quoted = `'${setting}'`;

    for (const command of [
      `git -c ${quoted} reset --hard`,
      `git -c ${quoted} checkout -- .`,
      `git -c ${quoted} restore alpha.txt`,
      `git -c ${quoted} commit --amend --no-edit`,
      `git -c ${quoted} branch -D keep`,
      `git --config-env=${setting.split('=')[0]}=EVIL_VALUE reset --hard`,
    ]) {
      bunTest.expect(decide(command, dir).kind, command).toBe('deny');
    }
  });

  bunTest.test('denies the exported and env-wrapped forms', () => {
    const { dir } = makeRepo();
    expectNot(
      'allow',
      [
        'export LD_PRELOAD=/opt/x.so; git reset --hard',
        'env GIT_EXEC_PATH=/opt/x git reset --hard',
        'export PATH=/opt/x:$PATH; git reset --hard',
      ],
      dir,
    );
  });

  bunTest.test('denies an autosquash rebase carrying an fsmonitor or hooks override', () => {
    const { dir } = makeRepo();
    const base = runGit(dir, 'rev-parse', 'origin/main');
    const actions: RuleActions = { 'git-rebase': 'allow' };
    const plain = `GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash ${base}`;
    bunTest.expect(decide(plain, dir, { actions }).kind).toBe('allow');

    for (const command of [
      `GIT_SEQUENCE_EDITOR=true git -c core.fsmonitor=./evil rebase -i --autosquash ${base}`,
      `GIT_SEQUENCE_EDITOR=true git -c core.hooksPath=/opt/hooks rebase -i --autosquash ${base}`,
      `PATH=/opt/x GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash ${base}`,
    ]) {
      bunTest.expect(decide(command, dir, { actions }).kind, command).toBe('deny');
    }
  });

  bunTest.test('does not trust a neutral editor under a PATH or HOME override', () => {
    const { dir } = makeRepo();
    bunTest.expect(decide('GIT_EDITOR=true git commit --amend', dir).kind).toBe('allow');

    for (const command of [
      'PATH=/opt/x GIT_EDITOR=true git commit --amend',
      'HOME=/opt/x GIT_EDITOR=true git commit --amend',
      'PATH=/opt/x GIT_EDITOR=true git commit',
      'PATH=/opt/x git -c core.editor=true commit',
    ]) {
      bunTest.expect(decide(command, dir).kind, command).toBe('deny');
    }
  });

  bunTest.test('still allows harmless identity overrides', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decide('git -c user.name=Someone -c commit.gpgsign=false reset --hard', dir).kind)
      .toBe('allow');
  });
});

bunTest.describe('A7 the editor override always runs', () => {
  bunTest.test('asks about an uninspected editor even in a temporary repository', () => {
    const { dir, top } = makeRepo();
    const options = { tempRoots: [top] };
    bunTest.expect(decide('git commit -m "wip"', dir, options).kind).toBe('allow');

    for (const command of [
      `cd ${dir} && GIT_EDITOR='sh -c id' git commit`,
      'git -c core.editor=./evil commit',
      "GIT_EDITOR='rm -rf x' git commit --amend",
      "GIT_EDITOR='sh -c id' git commit -m 'wip'",
      'GIT_EDITOR=true git -c core.editor=./evil commit --amend',
      'git -c sequence.editor=./evil commit --dry-run',
    ]) {
      const decision = decide(command, dir, options);
      bunTest.expect(decision.kind, command).not.toBe('allow');
    }
  });

  bunTest.test('asks about an uninspected editor in an ordinary repository', () => {
    const { dir } = makeRepo();
    expectNot('allow', ["GIT_EDITOR='sh -c id' git commit --amend"], dir);
    bunTest.expect(decide('GIT_EDITOR=true git commit --amend', dir).kind).toBe('allow');
  });
});

bunTest.describe('A8 git init in an existing directory', () => {
  bunTest.test('keeps the commit gate for an existing target', () => {
    const { top } = makeRepo();
    const options = { tempRoots: [top] };
    const existing = path.join(top, 'existing');
    mkdirSync(existing);

    for (const command of [
      `git init ${existing} && git commit -m "wip"`,
      'git init . && git commit -m "wip"',
      'git init && git commit -m "wip"',
      'git init "$HOME" && git commit -m "wip"',
      'git init ~ && git -C ~ commit -m "wip"',
    ]) {
      const decision = decide(command, existing, options);
      bunTest.expect(decision.kind, command).toBe('deny');
    }
  });

  bunTest.test('exempts a new directory only under a temporary root', () => {
    const { top } = makeRepo();
    const elsewhere = scratchRoot();
    const options = { tempRoots: [top] };
    bunTest
      .expect(decide('git init -q fresh && git -C fresh commit -m "wip"', top, options).kind)
      .toBe('warn');
    bunTest
      .expect(
        decide(
          `git init -q ${elsewhere}/fresh && git -C ${elsewhere}/fresh commit -m "wip"`,
          top,
          options,
        ).kind,
      )
      .toBe('deny');
    symlinkSync(elsewhere, path.join(top, 'link'));
    bunTest
      .expect(
        decide('git init -q link/fresh && git -C link/fresh commit -m "wip"', top, options).kind,
      )
      .toBe('deny');
  });
});

bunTest.describe('A9 format-patch output directories', () => {
  bunTest.test('checks every output directory and denies duplicates', () => {
    const { dir, top } = makeRepo();
    const options = { tempRoots: [top] };
    const protectedDirectory = path.join(scratchRoot(), 'protected');

    bunTest
      .expect(decide(`git format-patch -o ${top}/a origin/main`, dir, options).kind)
      .toBe('allow');

    for (const command of [
      `git format-patch -o ${top}/a -o ${protectedDirectory} -1`,
      `git format-patch -o ${protectedDirectory} -o ${top}/a -1`,
      `git format-patch --output-directory=${top}/a --output-directory ${protectedDirectory} -1`,
      `git format-patch -o${top}/a -o${top}/b -1`,
    ]) {
      bunTest.expect(decide(command, dir, options).kind, command).toBe('deny');
    }
  });

  bunTest.test('follows symlinks out of the temporary root', () => {
    const { dir, top } = makeRepo();
    const outside = scratchRoot();
    symlinkSync(outside, path.join(top, 'link'));
    const options = { tempRoots: [top] };
    const decision = decide(`git format-patch -o ${top}/link/out origin/main`, dir, options);
    bunTest.expect(decision.kind).not.toBe('allow');
    bunTest
      .expect(decide(`git format-patch -o ${top}/real origin/main`, dir, options).kind)
      .toBe('allow');
  });
});
