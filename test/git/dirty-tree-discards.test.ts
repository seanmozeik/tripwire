import * as bunTest from 'bun:test';
import { writeFileSync } from 'node:fs';
import path from 'node:path';

import { decideGit, makeRepo } from '../support/git-fixture';

// A dirty working tree holds data that no commit has. Each test builds a real
// repository whose tracked `alpha.txt` has an edit, with an untracked file.

const makeDirty = (): string => {
  const { dir } = makeRepo();
  writeFileSync(path.join(dir, 'alpha.txt'), 'alpha one\nlocal edit\n');
  writeFileSync(path.join(dir, 'scratch.txt'), 'untracked\n');

  return dir;
};

bunTest.describe('abbreviated long options', () => {
  bunTest.test.each([
    ['git clean --for', 'git-clean-fd'],
    ['git clean --fo', 'git-clean-fd'],
    ['git clean --f', 'git-clean-fd'],
    ['git checkout --forc shared', 'git-checkout-force'],
    ['git checkout --for shared', 'git-checkout-force'],
    ['git checkout --fo shared', 'git-checkout-force'],
    ['git checkout --f shared', 'git-checkout-force'],
    ['git switch --discard shared', 'git-switch-force'],
    ['git switch --disc shared', 'git-switch-force'],
    ['git switch --discard-chang shared', 'git-switch-force'],
    ['git switch --forc shared', 'git-switch-force'],
    ['git switch -fc fresh', 'git-switch-force'],
    ['git reset --har', 'git-reset-hard'],
    ['git reset --ha', 'git-reset-hard'],
    ['git restore --pathspec-f=paths.txt', 'git-restore-discard'],
    ['git restore --pathspec-from-file=paths.txt', 'git-restore-discard'],
    ['git restore --sour=HEAD~1 alpha.txt', 'git-restore-discard'],
    ['git gc --pru=now', 'git-gc-prune'],
    ['git tag --del v1', 'git-tag-delete'],
  ])('denies %s on a dirty tree', (command, rule) => {
    const dir = makeDirty();
    bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'deny', rule });
  });

  bunTest.test('keeps dry runs and read options allowed', () => {
    const dir = makeDirty();

    for (const command of [
      'git clean -n',
      'git clean --dry-run -f',
      'git clean --dry -f',
      'git clean -fdn',
      'git checkout -q shared',
      'git switch shared',
      'git switch -c fresh',
      'git reset',
      'git status',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });
});

bunTest.describe('path checkout without a separator', () => {
  bunTest.test.each([
    'git checkout alpha.txt',
    'git checkout HEAD alpha.txt',
    "git checkout ':/alpha.txt'",
    "git checkout '*.txt'",
    'git checkout -q alpha.txt',
    'git checkout alpha.txt beta.txt',
    'git checkout --ours alpha.txt',
    'git checkout --theirs alpha.txt',
    'git checkout --pathspec-from-file=paths.txt HEAD',
    'git checkout --pathspec-f=paths.txt',
    'git checkout shared -- alpha.txt',
  ])('denies %s when the path has uncommitted changes', (command) => {
    const dir = makeDirty();
    bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'deny' });
  });

  bunTest.test('allows a path without uncommitted changes and branch switches', () => {
    const dir = makeDirty();

    for (const command of [
      'git checkout beta.txt',
      'git checkout HEAD beta.txt',
      'git checkout shared',
      'git checkout main',
      'git checkout origin/shared',
      'git checkout -b fresh',
      'git checkout -b fresh shared',
      'git checkout HEAD',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('allows a path checkout on a clean tree', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git checkout alpha.txt', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git checkout HEAD alpha.txt', dir).kind).toBe('allow');
  });
});

bunTest.describe('checkout and switch that move or merge', () => {
  bunTest.test('denies resetting a protected branch', () => {
    const dir = makeDirty();
    bunTest
      .expect(decideGit('git checkout -B main shared', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-checkout-reset-branch' });
    bunTest
      .expect(decideGit('git switch -C main shared', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-switch-reset-branch' });
  });

  bunTest.test('asks before resetting an existing branch and allows a new one', () => {
    const dir = makeDirty();
    bunTest.expect(decideGit('git checkout -B shared topic', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git switch -C shared topic', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git switch --force-create shared', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git checkout -B fresh shared', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git switch -C fresh shared', dir).kind).toBe('allow');
  });

  bunTest.test('asks for a merging checkout only when the tree is dirty', () => {
    const dir = makeDirty();
    bunTest.expect(decideGit('git checkout -m shared', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git checkout --merge shared', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git switch -m shared', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git switch --merge shared', dir).kind).toBe('ask');

    const { dir: clean } = makeRepo();
    bunTest.expect(decideGit('git checkout -m shared', clean).kind).toBe('allow');
    bunTest.expect(decideGit('git switch -m shared', clean).kind).toBe('allow');
  });
});

bunTest.describe('git apply on a dirty tree', () => {
  bunTest.test.each([
    'git apply -R change.patch',
    'git apply --reverse change.patch',
    'git apply --index change.patch',
    'git apply --3way change.patch',
    'git apply -3 change.patch',
    'git apply --reject change.patch',
  ])('asks for %s', (command) => {
    const dir = makeDirty();
    bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'ask' });
  });

  bunTest.test('allows the same commands on a clean tree and plain apply on a dirty one', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git apply -R change.patch', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git apply --3way change.patch', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git apply --check change.patch', makeDirty()).kind).toBe('allow');
    bunTest.expect(decideGit('git apply change.patch', makeDirty()).kind).toBe('allow');
  });
});

bunTest.describe('moving or deleting refs', () => {
  bunTest.test.each([
    'git branch -f main HEAD~1',
    'git branch --force main HEAD~1',
    'git branch --forc main HEAD~1',
    'git branch -fq main HEAD~1',
    'git branch -M main',
    'git branch -m main old-main',
    'git reflog delete main@{1}',
    'git reflog delete refs/heads/main@{1}',
    'git symbolic-ref --delete refs/heads/main',
    'git symbolic-ref --del refs/heads/main',
  ])('denies %s for the protected branch', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir).kind).toBe('deny');
  });

  bunTest.test.each([
    'git branch -f shared HEAD~1',
    'git branch -C shared topic',
    'git tag -f v1',
    'git tag -fa v1 -m "release"',
    'git reflog delete HEAD@{1}',
    'git symbolic-ref -d refs/remotes/origin/HEAD',
    'git symbolic-ref --delete HEAD',
  ])('asks for %s', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir).kind).toBe('ask');
  });

  bunTest.test('keeps everyday branch, tag, reflog and gc commands allowed', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git branch fresh',
      'git branch fresh shared',
      'git branch --set-upstream-to=origin/shared topic',
      'git branch --list',
      'git tag v1',
      'git tag -a v2 -m "release"',
      'git reflog',
      'git reflog show topic',
      'git gc',
      'git symbolic-ref --short HEAD',
      'git symbolic-ref HEAD',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('keeps a gc prune denied', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git gc --prune=now', dir).kind).toBe('deny');
    bunTest.expect(decideGit('git reflog expire --all', dir).kind).toBe('deny');
  });
});
