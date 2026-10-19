import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { analyzeBash } from '../../src/lib/bash';
import type { GitConfig } from '../../src/lib/config';
import type { RuleActions } from '../../src/lib/rule-actions';
import { bashGit } from '../../src/rules/bash-git';

// Every test builds a real repository in a temporary directory, so the state
// probe runs against real Git objects, refs, and worktrees.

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
  writeFileSync(path.join(dir, name), text);
};

const commit = (dir: string, name: string, text: string): void => {
  write(dir, name, text);
  runGit(dir, 'add', name);
  runGit(dir, 'commit', '-m', `chore: update ${name}`);
};

// A work repository with `origin/main` and `main` equal, plus an unpushed
// branch `topic` that is checked out.
const makeRepo = (): { readonly dir: string; readonly top: string } => {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-state-')));
  roots.push(top);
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

bunTest.describe('commit --amend', () => {
  bunTest.test('allows an unpushed commit on an unprotected branch', () => {
    const { dir } = makeRepo();
    bunTest.expect(decide('git commit --amend -m "fix: reword"', dir).kind).toBe('allow');
    bunTest.expect(decide('git -C . commit --amend --no-edit', dir).kind).toBe('allow');
  });

  bunTest.test('denies a pushed commit', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', 'origin', 'topic');
    bunTest
      .expect(decide('git commit --amend -m "fix: reword"', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-commit-amend' });
  });

  bunTest.test('denies a protected branch even when unpushed', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    commit(dir, 'delta.txt', 'delta\n');
    bunTest.expect(decide('git commit --amend --no-edit', dir).kind).toBe('deny');
  });

  bunTest.test('fails closed when the repository is unknown', () => {
    bunTest
      .expect(decide('git commit --amend --no-edit', '/nonexistent/fixture').kind)
      .toBe('deny');
    bunTest.expect(decide('git commit --amend --no-edit', tmpdir()).kind).toBe('deny');
  });

  bunTest.test('does not trust a state probed before an earlier push in the command', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decide('git push origin topic && git commit --amend --no-edit', dir).kind)
      .toBe('deny');
  });

  bunTest.test('does not probe a repository named by git-dir or GIT_DIR', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decide(`git --git-dir=${dir}/.git commit --amend --no-edit`, dir).kind)
      .toBe('deny');
    bunTest.expect(decide('GIT_DIR=.git git commit --amend --no-edit', dir).kind).toBe('deny');
  });
});

bunTest.describe('branch -D', () => {
  bunTest.test('allows a tip that is on a remote-tracking ref', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', 'origin', 'topic');
    runGit(dir, 'checkout', 'main');
    runGit(dir, 'fetch', 'origin');
    commit(dir, 'delta.txt', 'delta\n');
    bunTest.expect(decide('git branch -D topic', dir).kind).toBe('allow');
  });

  bunTest.test('allows a branch merged into HEAD', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    runGit(dir, 'merge', '--ff-only', 'topic');
    bunTest.expect(decide('git branch -D topic', dir).kind).toBe('allow');
  });

  bunTest.test('denies an unmerged, unpushed branch', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    bunTest
      .expect(decide('git branch -D topic', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-branch-force-delete' });
  });

  bunTest.test('denies the current branch and protected branches', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', 'origin', 'topic');
    bunTest.expect(decide('git branch -D topic', dir).kind).toBe('deny');
    bunTest.expect(decide('git branch -D main', dir).rule).toBe('git-branch-delete-protected');
  });

  bunTest.test('denies a missing branch and remote-branch deletion', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    bunTest.expect(decide('git branch -D absent', dir).kind).toBe('deny');
    bunTest.expect(decide('git branch -D -r origin/main', dir).kind).toBe('deny');
  });
});

bunTest.describe('reset --hard', () => {
  bunTest.test('allows a clean tree reset to HEAD', () => {
    const { dir } = makeRepo();
    write(dir, 'untracked.txt', 'not tracked\n');
    bunTest.expect(decide('git reset --hard', dir).kind).toBe('allow');
    bunTest.expect(decide('git reset --hard HEAD', dir).kind).toBe('allow');
  });

  bunTest.test('allows moving back when the old HEAD is on another ref', () => {
    const { dir } = makeRepo();
    runGit(dir, 'branch', 'keep');
    bunTest.expect(decide('git reset --hard HEAD~1', dir).kind).toBe('allow');
  });

  bunTest.test('denies when the old HEAD would be lost', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decide('git reset --hard HEAD~1', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-reset-hard' });
  });

  bunTest.test('denies a dirty tree', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha edited\n');
    bunTest.expect(decide('git reset --hard', dir).kind).toBe('deny');
  });

  bunTest.test('denies a staged change and a merge in progress', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha staged\n');
    runGit(dir, 'add', 'alpha.txt');
    bunTest.expect(decide('git reset --hard', dir).kind).toBe('deny');
  });

  bunTest.test('does not trust a clean tree after an earlier write in the command', () => {
    const { dir } = makeRepo();
    bunTest.expect(decide('echo changed > alpha.txt; git reset --hard', dir).kind).toBe('deny');
  });
});

const conflicted = (): string => {
  const { dir } = makeRepo();
  runGit(dir, 'checkout', '-b', 'side', 'main');
  commit(dir, 'alpha.txt', 'alpha side\n');
  runGit(dir, 'checkout', 'topic');
  commit(dir, 'alpha.txt', 'alpha topic\n');
  runGit(dir, 'merge', 'side');

  return dir;
};

bunTest.describe('checkout and restore of paths', () => {
  bunTest.test.each([
    'git checkout -- alpha.txt',
    'git checkout HEAD -- alpha.txt',
    'git restore alpha.txt',
    'git restore --source=HEAD~1 --worktree alpha.txt',
    'git checkout -- .',
  ])('allows %s when nothing is modified', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decide(command, dir).kind).toBe('allow');
  });

  bunTest.test.each([
    'git checkout -- alpha.txt',
    'git checkout HEAD -- alpha.txt',
    'git restore alpha.txt',
    'git restore --staged --worktree alpha.txt',
    'git checkout .',
    'git checkout -- ./alpha.txt beta.txt',
    'git checkout -- "*.txt"',
  ])('denies %s when the path is modified or a glob', (command) => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha edited\n');
    bunTest.expect(decide(command, dir).kind).toBe('deny');
  });

  bunTest.test('denies a staged-only change', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha staged\n');
    runGit(dir, 'add', 'alpha.txt');
    runGit(dir, 'checkout', '--', 'alpha.txt');
    write(dir, 'alpha.txt', 'alpha one\n');
    bunTest.expect(decide('git restore alpha.txt', dir).kind).toBe('deny');
  });

  bunTest.test('allows restoring only the index', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha edited\n');
    runGit(dir, 'add', 'alpha.txt');
    bunTest.expect(decide('git restore --staged alpha.txt', dir).kind).toBe('allow');
  });

  bunTest.test('allows ours and theirs for unmerged paths only', () => {
    const dir = conflicted();
    bunTest.expect(decide('git checkout --ours -- alpha.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git checkout --theirs -- alpha.txt', dir).kind).toBe('allow');
    bunTest.expect(decide('git restore --ours alpha.txt', dir).kind).toBe('allow');
    write(dir, 'gamma.txt', 'gamma edited\n');
    bunTest.expect(decide('git checkout --ours -- gamma.txt', dir).kind).toBe('deny');
    bunTest.expect(decide('git checkout -- alpha.txt', dir).kind).toBe('deny');
    bunTest.expect(decide('git checkout topic --ours -- alpha.txt', dir).kind).toBe('deny');
  });

  bunTest.test('denies paths outside the repository and unknown repositories', () => {
    const { dir } = makeRepo();
    bunTest.expect(decide('git checkout -- ../outside.txt', dir).kind).toBe('deny');
    bunTest.expect(decide('git checkout -- alpha.txt', '/nonexistent/fixture').kind).toBe('deny');
  });

  bunTest.test('names a patch file and never advises stash', () => {
    const { dir } = makeRepo();
    write(dir, 'alpha.txt', 'alpha edited\n');

    for (const command of [
      'git checkout -- alpha.txt',
      'git restore alpha.txt',
      'git checkout .',
      'git reset --hard',
    ]) {
      const decision = decide(command, dir);
      bunTest.expect(decision.kind, command).toBe('deny');
      bunTest.expect(decision.message, command).not.toMatch(/git stash push|git stash`? to/u);
      bunTest.expect(decision.message, command).toContain('git diff');
    }

    bunTest
      .expect(decide('git checkout -- alpha.txt', dir).message)
      .toContain('git apply <patch-file>');
  });
});

const tempRepo = (): string => makeRepo().dir;

bunTest.describe('commit message gate', () => {
  bunTest.test('enforces the format in an ordinary repository', () => {
    const dir = tempRepo();
    bunTest.expect(decide('git commit -m "wip"', dir).rule).toBe('git-commit-non-conventional');
    bunTest.expect(decide('git commit', dir).rule).toBe('git-commit-no-message');
    bunTest.expect(decide('git commit -m "feat: add thing"', dir).kind).toBe('allow');
  });

  bunTest.test.each([
    'git commit --dry-run -m "wip"',
    'git commit --dry-run',
    'git commit --fixup HEAD',
    'git commit --fixup=HEAD -m "extra body"',
    'git commit --squash=HEAD -m "extra body"',
    'GIT_EDITOR=true git commit --amend',
    'GIT_EDITOR=: git commit --amend --no-edit',
    'git -c core.editor=true commit --amend',
  ])('skips the gate for %s', (command) => {
    const dir = tempRepo();
    bunTest.expect(decide(command, dir).kind).toBe('allow');
  });

  bunTest.test('still enforces a message given with a neutral editor', () => {
    const dir = tempRepo();
    bunTest.expect(decide('GIT_EDITOR=true git commit -m "wip"', dir).kind).toBe('deny');
  });

  bunTest.test('skips the gate for a repository under a temporary tree', () => {
    const { dir, top } = makeRepo();
    bunTest.expect(decide('git commit -m "wip"', dir).kind).toBe('deny');
    bunTest
      .expect(decide('git commit -m "wip"', dir, { tempRoots: [tmpdir(), top] }).kind)
      .toBe('allow');
    bunTest
      .expect(decide('git commit -m "wip"', dir, { tempRoots: [path.join(top, 'elsewhere')] }).kind)
      .toBe('deny');
  });

  bunTest.test('skips the gate for a repository created earlier in the command', () => {
    const { top } = makeRepo();
    const fresh = path.join(top, 'fresh');
    mkdirSync(fresh);
    bunTest.expect(decide('git init -q && git commit -m "wip"', fresh).kind).toBe('warn');
    bunTest
      .expect(decide('git init -q fresh2 && git -C fresh2 commit -m "wip"', top).kind)
      .toBe('warn');
    bunTest.expect(decide('git commit -m "wip"', fresh).kind).toBe('deny');
  });
});

const sequenceEditor = 'GIT_SEQUENCE_EDITOR=true';

bunTest.describe('interactive autosquash rebase', () => {
  bunTest.test('is no longer denied on unpushed commits and follows rule actions', () => {
    const { dir } = makeRepo();
    const base = runGit(dir, 'rev-parse', 'origin/main');
    runGit(dir, 'checkout', '-b', 'feature');
    commit(dir, 'delta.txt', 'delta\n');
    const command = `${sequenceEditor} git rebase -i --autosquash ${base}`;
    bunTest.expect(decide(command, dir)).toMatchObject({ kind: 'ask', rule: 'git-rebase' });
    bunTest.expect(decide(command, dir, { actions: { 'git-rebase': 'allow' } }).kind).toBe('allow');
    bunTest
      .expect(
        decide(`GIT_SEQUENCE_EDITOR=: git rebase --interactive --autosquash ${base}`, dir).kind,
      )
      .toBe('ask');
  });

  bunTest.test('stays denied for pushed commits', () => {
    const { dir } = makeRepo();
    const base = runGit(dir, 'rev-parse', 'origin/main');
    runGit(dir, 'push', 'origin', 'topic');
    bunTest
      .expect(decide(`${sequenceEditor} git rebase -i --autosquash ${base}`, dir))
      .toMatchObject({ kind: 'deny', rule: 'git-rebase-interactive' });
  });

  bunTest.test.each([
    'GIT_SEQUENCE_EDITOR=vim git rebase -i --autosquash BASE',
    'git rebase -i --autosquash BASE',
    `${sequenceEditor} git rebase -i BASE`,
    `${sequenceEditor} git rebase -i --autosquash --exec ./check.sh BASE`,
    `${sequenceEditor} git rebase -i --autosquash -x ./check.sh BASE`,
    `${sequenceEditor} git rebase -i --autosquash --root`,
  ])('stays denied: %s', (command) => {
    const { dir } = makeRepo();
    const base = runGit(dir, 'rev-parse', 'origin/main');
    bunTest.expect(decide(command.replace('BASE', base), dir).kind).toBe('deny');
  });

  bunTest.test('stays denied on a protected branch and for unknown repositories', () => {
    const { dir } = makeRepo();
    const base = runGit(dir, 'rev-parse', 'origin/main');
    bunTest
      .expect(
        decide(`${sequenceEditor} git rebase -i --autosquash ${base}`, '/nonexistent/fixture').kind,
      )
      .toBe('deny');
    runGit(dir, 'checkout', 'main');
    commit(dir, 'delta.txt', 'delta\n');
    bunTest
      .expect(decide(`${sequenceEditor} git rebase -i --autosquash HEAD~1`, dir).kind)
      .toBe('deny');
  });
});

bunTest.describe('plumbing classification', () => {
  bunTest.test.each([
    'git for-each-ref --format=%(refname) refs/heads',
    'git merge-tree --write-tree topic main',
    'git cherry -v origin/main',
    'git range-diff main...topic',
    'git patch-id --stable',
    'git check-attr -a alpha.txt',
    'git hash-object alpha.txt',
    'git hash-object --stdin',
    'git format-patch --stdout origin/main',
    'git apply --check change.patch',
    'git apply --stat change.patch',
  ])('treats %s as a free read', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decide(command, dir)).toMatchObject({ kind: 'allow' });
  });

  bunTest.test('keeps writing variants out of the free reads', () => {
    const { dir, top } = makeRepo();
    bunTest.expect(decide('git hash-object -w alpha.txt', dir).kind).toBe('warn');
    bunTest.expect(decide('git format-patch origin/main', dir).kind).toBe('warn');
    bunTest
      .expect(
        decide(`git format-patch -o ${top}/patches origin/main`, dir, { tempRoots: [top] }).kind,
      )
      .toBe('allow');
    bunTest
      .expect(decide(`git format-patch -o ${top}/patches origin/main`, dir, { tempRoots: [] }).kind)
      .toBe('warn');
  });

  bunTest.test('classifies git apply as a write with a literal-path guard', () => {
    const { dir } = makeRepo();
    bunTest.expect(decide('git apply -R change.patch', dir).kind).toBe('allow');
    bunTest.expect(decide('git apply change.patch', dir).kind).toBe('allow');
    bunTest.expect(decide('git apply --check --apply change.patch', dir).kind).toBe('allow');
    bunTest.expect(decide('git apply', dir).rule).toBe('git-apply');
    bunTest.expect(decide('git apply --unsafe-paths change.patch', dir).rule).toBe('git-apply');
    bunTest.expect(decide('git apply --directory=/etc change.patch', dir).rule).toBe('git-apply');
    bunTest.expect(decide('git apply -R "$PATCH"', dir).kind).toBe('deny');
  });

  bunTest.test('keeps the dangerous commands denied', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git stash drop',
      'git update-ref -d refs/heads/topic',
      'git push --force origin topic',
      'git clean -fd',
    ]) {
      bunTest.expect(decide(command, dir).kind, command).toBe('deny');
    }
  });
});
