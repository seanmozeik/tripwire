import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { analyzeBash } from '../../src/lib/bash';
import type { GitConfig } from '../../src/lib/config';
import type { Decision } from '../../src/lib/decision';
import { bashGit } from '../../src/rules/bash-git';

// Real repositories in temporary directories, for Git rules that read state.

const roots: string[] = [];

bunTest.afterAll(() => {
  for (const root of roots) {
    rmSync(root, { recursive: true, force: true });
  }
});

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

  if (result.exitCode !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${result.stderr.toString()}`);
  }

  return result.stdout.toString().trim();
};

const commit = (dir: string, name: string, text: string): void => {
  writeFileSync(path.join(dir, name), text);
  runGit(dir, 'add', name);
  runGit(dir, 'commit', '-m', `chore: update ${name}`);
};

interface Fixture {
  readonly dir: string;
  readonly top: string;
  readonly remote: string;
}

// `main` and `shared` are pushed. `topic` is checked out with one unpushed
// commit on top of `shared`. Tracked files: alpha.txt, beta.txt.
const makeRepo = (): Fixture => {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-fixture-')));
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
  runGit(dir, 'checkout', '-b', 'shared');
  commit(dir, 'shared.txt', 'shared one\n');
  runGit(dir, 'push', 'origin', 'shared');
  runGit(dir, 'checkout', '-b', 'topic');
  commit(dir, 'gamma.txt', 'gamma one\n');

  return { dir, top, remote };
};

const policy: GitConfig = { protectedBranches: ['main'], enforceConventionalCommits: true };

interface DecideOptions {
  readonly tempRoots?: readonly string[];
  readonly config?: GitConfig;
}

// Runs the Git rule alone. Temporary roots default to none, so a fixture under
// the system temporary directory does not count as scratch space.
const decideGit = (command: string, cwd: string, options: DecideOptions = {}): Decision =>
  bashGit(
    analyzeBash(command, { cwd }),
    options.config ?? policy,
    {},
    { tempRoots: options.tempRoots ?? [] },
  );

export type { Fixture };

export { commit, decideGit, makeRepo, policy, runGit };
