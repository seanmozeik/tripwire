import * as bunTest from 'bun:test';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

import { decideGit, makeRepo, runGit } from '../support/git-fixture';

bunTest.describe('git pull --rebase', () => {
  bunTest.test('asks when the rebase would replay commits a remote already holds', () => {
    const { dir } = makeRepo();
    // `topic` carries the pushed `shared` commit, which `main` lacks.
    bunTest
      .expect(decideGit('git pull --rebase origin main', dir))
      .toMatchObject({ kind: 'ask', rule: 'git-pull-rebase' });
    bunTest.expect(decideGit('git pull -r origin main', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git pull --rebase=merges origin main', dir).kind).toBe('ask');
  });

  bunTest.test('asks when configuration turns a plain pull into a rebase', () => {
    const { dir } = makeRepo();
    runGit(dir, 'config', 'pull.rebase', 'true');
    bunTest.expect(decideGit('git pull origin main', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git pull --no-rebase origin main', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git pull --rebase=false origin main', dir).kind).toBe('allow');
  });

  bunTest.test('asks when the target cannot be found', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git pull --rebase', dir).kind).toBe('ask');
    bunTest.expect(decideGit('git pull --rebase', '/nonexistent/fixture').kind).toBe('ask');
  });

  bunTest.test('allows a rebase that replays only unpushed commits', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', '-b', 'local-only', 'main');
    runGit(dir, 'branch', '--set-upstream-to=origin/main');
    runGit(dir, 'commit', '--allow-empty', '-m', 'chore: local work');
    bunTest.expect(decideGit('git pull --rebase', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git pull --rebase origin main', dir).kind).toBe('allow');
  });

  bunTest.test('allows a rebase of a branch that equals its upstream', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'shared');
    runGit(dir, 'branch', '--set-upstream-to=origin/shared');
    bunTest.expect(decideGit('git pull --rebase', dir).kind).toBe('allow');
  });

  bunTest.test('keeps ordinary pulls allowed', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git pull', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git pull origin main', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git pull --ff-only', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git pull --no-rebase', dir).kind).toBe('allow');
  });

  bunTest.test('denies -u and names the command that sets an upstream', () => {
    const { dir } = makeRepo();
    const decision = decideGit('git pull -u', dir);

    bunTest.expect(decision).toMatchObject({ kind: 'deny', rule: 'git-fetch-update-head' });
    bunTest.expect(JSON.stringify(decision)).toContain('git push -u');
    bunTest.expect(decideGit('git fetch -u', dir).kind).toBe('deny');
    bunTest.expect(decideGit('git push -u origin topic', dir).kind).toBe('allow');
  });
});

bunTest.describe('commit --amend with a missing remote-tracking ref', () => {
  bunTest.test('denies when the upstream is configured but its tracking ref is gone', () => {
    const { dir } = makeRepo();
    runGit(dir, 'push', '--set-upstream', 'origin', 'topic');
    bunTest.expect(decideGit('git commit --amend --no-edit', dir).kind).toBe('deny');
    runGit(dir, 'update-ref', '-d', 'refs/remotes/origin/topic');
    bunTest
      .expect(decideGit('git commit --amend --no-edit', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-commit-amend' });
  });

  bunTest.test('allows an unpushed commit with no upstream, with or without a remote', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git commit --amend --no-edit', dir).kind).toBe('allow');
    runGit(dir, 'remote', 'remove', 'origin');
    bunTest.expect(decideGit('git commit --amend --no-edit', dir).kind).toBe('allow');
  });

  bunTest.test('allows an unpushed commit whose upstream tracking ref exists', () => {
    const { dir } = makeRepo();
    runGit(dir, 'branch', '--set-upstream-to=origin/main', 'topic');
    bunTest.expect(decideGit('git commit --amend --no-edit', dir).kind).toBe('allow');
  });
});

bunTest.describe('commit message gate and git init', () => {
  bunTest.test('gates a plain commit in a repository outside the temporary roots', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decideGit('git commit -m "bad message"', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-commit-non-conventional' });
    bunTest.expect(decideGit('git commit -m "fix: good message"', dir).kind).toBe('allow');
  });

  bunTest.test('exempts a repository under a temporary root only', () => {
    const { dir, top } = makeRepo();
    bunTest
      .expect(decideGit('git commit -m "bad message"', dir, { tempRoots: [top] }).kind)
      .toBe('allow');
  });

  bunTest.test(
    'does not exempt a commit after init of the current or an existing directory',
    () => {
      const { dir, top } = makeRepo();
      const existing = path.join(top, 'scratch', 'existing');
      mkdirSync(existing, { recursive: true });
      const options = { tempRoots: [path.join(top, 'scratch')] };

      for (const command of [
        'git init . && git commit -m "bad message"',
        `git init ${existing} && git commit -m "bad message"`,
        `git init ${existing} && git -C ${existing} commit -m "bad message"`,
        'git init /usr/local/example-project && git commit -m "bad message"',
      ]) {
        bunTest
          .expect(decideGit(command, dir, options), command)
          .toMatchObject({ kind: 'deny', rule: 'git-commit-non-conventional' });
      }
    },
  );

  bunTest.test('exempts a commit in a repository created by init under a temporary root', () => {
    const { dir, top } = makeRepo();
    const scratch = path.join(top, 'scratch');
    mkdirSync(scratch);
    const fresh = path.join(scratch, 'fresh');

    bunTest
      .expect(
        decideGit(`git init ${fresh} && git -C ${fresh} commit -m "bad message"`, dir, {
          tempRoots: [scratch],
        }).kind,
      )
      .toBe('warn');
  });
});

bunTest.describe('git format-patch output directory', () => {
  bunTest.test.each([
    'git format-patch -o /etc HEAD~1',
    'git format-patch -o/etc HEAD~1',
    'git format-patch -o ../../../etc HEAD~1',
    'git format-patch -o../../../etc HEAD~1',
    'git format-patch -o /home/example/.ssh HEAD~1',
    'git format-patch --output-directory=/etc HEAD~1',
    'git format-patch --output-directory /etc HEAD~1',
    'git format-patch --output-dir=/etc HEAD~1',
    'git format-patch -o .git HEAD~1',
    'git format-patch -o .git/hooks HEAD~1',
    'git format-patch -o ../sibling HEAD~1',
  ])('denies %s', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'deny' });
  });

  bunTest.test('allows a directory inside the working tree and a temporary directory', () => {
    const { dir, top } = makeRepo();

    for (const command of [
      'git format-patch -o patches HEAD~1',
      'git format-patch -opatches HEAD~1',
      'git format-patch --output-directory=./out/patches HEAD~1',
      'git format-patch --stdout HEAD~1',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).not.toBe('deny');
    }

    bunTest
      .expect(
        decideGit(`git format-patch -o ${path.join(top, 'out')} HEAD~1`, dir, { tempRoots: [top] })
          .kind,
      )
      .toBe('allow');
  });
});
