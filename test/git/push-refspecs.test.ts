import * as bunTest from 'bun:test';

import { decideGit, makeRepo, runGit } from '../support/git-fixture';

// Pushes reach a protected branch or rewrite a pushed branch through many
// spellings. Each test runs the rule against a real repository.

bunTest.describe('force pushes through unusual shapes', () => {
  bunTest.test.each([
    'git push -fu origin shared',
    'git push -df origin shared',
    'git push -fd origin shared',
    'git push -uf origin shared',
    'git push -f origin shared',
    'git push --force origin shared',
    'git push --for origin shared',
    'git push --force-with-lease origin shared',
  ])('denies the force flag in %s', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir).kind).toBe('deny');
  });

  bunTest.test.each([
    'git push origin shared +main',
    'git push origin +main',
    'git push origin +main:main',
    'git push origin +HEAD:main',
    'git push origin +refs/heads/main',
  ])('denies a bare plus refspec that reaches the protected branch: %s', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'deny' });
  });

  bunTest.test.each(['git push origin +HEAD:shared', 'git push origin +shared'])(
    'denies a plus refspec that rewrites a pushed branch: %s',
    (command) => {
      const { dir } = makeRepo();
      runGit(dir, 'checkout', 'shared');
      bunTest
        .expect(decideGit(command, dir))
        .toMatchObject({ kind: 'deny', rule: 'git-force-push' });
    },
  );

  bunTest.test('allows a plus refspec that creates a branch no remote knows', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git push origin +topic', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git push origin +topic:fresh-name', dir).kind).toBe('allow');
    bunTest.expect(decideGit('git push origin +HEAD:fresh-name', dir).kind).toBe('allow');
  });

  bunTest.test('denies a plus refspec when the state cannot be read', () => {
    bunTest.expect(decideGit('git push origin +topic', '/nonexistent/fixture').kind).toBe('deny');
  });
});

bunTest.describe('protected branches through implicit and glob forms', () => {
  bunTest.test('denies a plain push while a protected branch is checked out', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    bunTest
      .expect(decideGit('git push', dir))
      .toMatchObject({ kind: 'deny', rule: 'git-push-protected' });
    bunTest.expect(decideGit('git push origin', dir).kind).toBe('deny');
  });

  bunTest.test('denies HEAD while a protected branch is checked out', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    bunTest.expect(decideGit('git push origin HEAD', dir).kind).toBe('deny');
    bunTest.expect(decideGit('git push -u origin HEAD', dir).kind).toBe('deny');
  });

  bunTest.test('denies the upstream mapping to a protected branch', () => {
    const { dir } = makeRepo();
    runGit(dir, 'branch', '--set-upstream-to=origin/main', 'topic');
    runGit(dir, 'config', 'push.default', 'upstream');
    bunTest.expect(decideGit('git push', dir).kind).toBe('deny');
  });

  bunTest.test('denies the matching mode and a configured push refspec', () => {
    const { dir } = makeRepo();
    runGit(dir, 'config', 'push.default', 'matching');
    bunTest.expect(decideGit('git push', dir).kind).toBe('deny');
    runGit(dir, 'config', 'push.default', 'simple');
    runGit(dir, 'config', 'remote.origin.push', 'refs/heads/*:refs/heads/*');
    bunTest.expect(decideGit('git push', dir).kind).toBe('deny');
  });

  bunTest.test.each([
    'git push --all origin',
    'git push origin --all',
    'git push origin refs/heads/*',
    'git push origin "refs/heads/*"',
    "git push origin '*'",
    'git push origin refs/heads/*:refs/heads/*',
    'git push --mirror',
    'git push --mirror origin',
  ])('denies %s', (command) => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit(command, dir).kind).toBe('deny');
  });

  bunTest.test('keeps ordinary pushes of other branches', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git push',
      'git push origin',
      'git push origin HEAD',
      'git push origin topic',
      'git push -u origin topic',
      'git push --set-upstream origin topic',
      'git push origin topic:topic-copy',
      'git push --tags origin',
      'git push origin feature/main',
    ]) {
      bunTest.expect(decideGit(command, dir).kind, command).toBe('allow');
    }
  });

  bunTest.test('treats a repository without protected branches as unrestricted', () => {
    const { dir } = makeRepo();
    runGit(dir, 'checkout', 'main');
    bunTest
      .expect(decideGit('git push', dir, { config: { protectedBranches: [] } }).kind)
      .toBe('allow');
  });

  bunTest.test('denies a plain push when the repository cannot be read', () => {
    bunTest.expect(decideGit('git push', '/nonexistent/fixture').kind).toBe('deny');
  });
});

bunTest.describe('branch deletion through push', () => {
  bunTest.test('asks for the short delete flag on a pushed branch', () => {
    const { dir } = makeRepo();
    bunTest
      .expect(decideGit('git push origin -d shared', dir))
      .toMatchObject({ kind: 'ask', rule: 'git-push-delete' });
    bunTest.expect(decideGit('git push -d origin shared', dir).kind).toBe('ask');
  });

  bunTest.test('keeps the long delete flag and a colon refspec denied', () => {
    const { dir } = makeRepo();
    bunTest.expect(decideGit('git push origin --delete shared', dir).kind).toBe('deny');
    bunTest.expect(decideGit('git push origin --del shared', dir).kind).toBe('deny');
    bunTest.expect(decideGit('git push origin :shared', dir).kind).toBe('deny');
  });

  bunTest.test('denies deleting a protected branch in every spelling', () => {
    const { dir } = makeRepo();

    for (const command of [
      'git push origin -d main',
      'git push origin --delete main',
      'git push origin :main',
      'git push -d origin refs/heads/main',
    ]) {
      bunTest.expect(decideGit(command, dir)).toMatchObject({ kind: 'deny' });
    }
  });
});
