import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Effect } from 'effect';

import { analyzeBash } from '../../src/lib/bash';
import { loadConfigResult, type ToolPolicy } from '../../src/lib/config';
import { toolPolicy } from '../../src/rules/tool-policy';

const policies: readonly ToolPolicy[] = [
  {
    rule: 'use-bun-not-npm',
    executables: ['npm', 'npx', 'pnpm', 'yarn'],
    action: 'deny',
    message: 'Use bun.',
  },
];

let root = '';

const project = (name: string, files: Record<string, string>): string => {
  const dir = path.join(root, name);

  mkdirSync(dir, { recursive: true });

  for (const [file, content] of Object.entries(files)) {
    writeFileSync(path.join(dir, file), content);
  }

  return dir;
};

const run = (command: string, cwd: string, list: readonly ToolPolicy[] = policies) =>
  toolPolicy(analyzeBash(command, { cwd }), list);

bunTest.beforeEach(() => {
  root = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-pm-')));
});

bunTest.afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

bunTest.describe('package-manager policy follows the project', () => {
  bunTest.test('denies npm in a project with no declared manager', () => {
    const dir = project('plain', { 'package.json': '{}' });

    bunTest.expect(run('npm install', dir).kind).toBe('deny');
  });

  bunTest.test('denies npm outside any package', () => {
    bunTest.expect(run('npm install', root).kind).toBe('deny');
  });

  bunTest.test('allows pnpm when packageManager names pnpm', () => {
    const dir = project('a', { 'package.json': '{"packageManager":"pnpm@9.1.0+sha512.abc"}' });

    bunTest.expect(run('pnpm install', dir).kind).toBe('allow');
    bunTest.expect(run('npx vitest', dir).kind).toBe('allow');
  });

  bunTest.test('allows by lockfile', () => {
    const pnpm = project('p', { 'package.json': '{}', 'pnpm-lock.yaml': '' });
    const npm = project('n', { 'package.json': '{}', 'package-lock.json': '{}' });
    const yarn = project('y', { 'package.json': '{}', 'yarn.lock': '' });

    bunTest.expect(run('pnpm install', pnpm).kind).toBe('allow');
    bunTest.expect(run('npm ci', npm).kind).toBe('allow');
    bunTest.expect(run('yarn install', yarn).kind).toBe('allow');
  });

  bunTest.test('finds the lockfile above a workspace package', () => {
    const top = project('mono', { 'package.json': '{}', 'pnpm-lock.yaml': '' });
    const child = path.join(top, 'packages', 'app');

    mkdirSync(child, { recursive: true });
    writeFileSync(path.join(child, 'package.json'), '{}');
    bunTest.expect(run('pnpm test', child).kind).toBe('allow');
    bunTest.expect(run('pnpm test', path.join(child)).kind).toBe('allow');
  });

  bunTest.test('a bun project keeps the policy', () => {
    const lock = project('b', { 'package.json': '{}', 'bun.lock': '' });
    const field = project('c', { 'package.json': '{"packageManager":"bun@1.4.0"}' });

    bunTest.expect(run('npm install', lock).kind).toBe('deny');
    bunTest.expect(run('npm install', field).kind).toBe('deny');
  });

  bunTest.test('packageManager wins over a stray lockfile', () => {
    const dir = project('d', {
      'package.json': '{"packageManager":"bun@1.4.0"}',
      'package-lock.json': '{}',
    });

    bunTest.expect(run('npm install', dir).kind).toBe('deny');
  });

  bunTest.test('covers mise exec wrapping npx', () => {
    const dir = project('m', { 'package.json': '{}', 'pnpm-lock.yaml': '' });
    const plain = project('mp', { 'package.json': '{}' });

    bunTest.expect(run('mise exec -- npx tsx --test', dir).kind).toBe('allow');
    bunTest.expect(run('mise exec -- npx tsx --test', plain).kind).toBe('deny');
  });

  bunTest.test('--dir and -C select another project than the cwd', () => {
    const pnpm = project('pnpm-app', { 'package.json': '{}', 'pnpm-lock.yaml': '' });
    const bun = project('bun-app', { 'package.json': '{}', 'bun.lock': '' });

    bunTest.expect(run(`pnpm --dir ${pnpm} install`, bun).kind).toBe('allow');
    bunTest.expect(run(`pnpm -C ${pnpm} install`, bun).kind).toBe('allow');
    bunTest.expect(run(`pnpm --dir=${pnpm} install`, bun).kind).toBe('allow');
    bunTest.expect(run(`pnpm --dir ${bun} install`, pnpm).kind).toBe('deny');
    bunTest.expect(run(`pnpm -C ${bun} install`, pnpm).kind).toBe('deny');
    bunTest.expect(run('pnpm -C ../pnpm-app install', bun).kind).toBe('allow');
  });

  bunTest.test('an unresolved directory keeps the policy', () => {
    const dir = project('e', { 'package.json': '{}', 'pnpm-lock.yaml': '' });

    bunTest.expect(run('pnpm -C "$TARGET" install', dir).kind).toBe('deny');
  });

  bunTest.test('unlessProject: [] turns the built-in skip off', () => {
    const dir = project('f', { 'package.json': '{}', 'pnpm-lock.yaml': '' });

    const strict: readonly ToolPolicy[] = [
      {
        rule: 'use-bun-not-npm',
        executables: ['pnpm'],
        action: 'deny',
        message: 'Use bun.',
        unlessProject: [],
      },
    ];

    bunTest.expect(run('pnpm install', dir, strict).kind).toBe('deny');
  });

  bunTest.test('unlessProject can name bun for a non-package-manager policy', () => {
    const dir = project('g', { 'package.json': '{}', 'bun.lock': '' });

    const list: readonly ToolPolicy[] = [
      { rule: 'x', executables: ['tsc'], action: 'warn', message: 'x', unlessProject: ['bun'] },
    ];

    bunTest.expect(run('tsc --noEmit', dir, list).kind).toBe('allow');
    bunTest.expect(run('tsc --noEmit', root, list).kind).toBe('warn');
  });
});

bunTest.describe('registry subcommand exemptions', () => {
  bunTest.test.each([
    'npm view lodash version',
    'npm config get registry',
    'npm ping',
    'npm whoami',
  ])('allows %s', (command) => {
    bunTest.expect(run(command, root).kind).not.toBe('deny');
  });

  bunTest.test('npm view allows with a bun info hint', () => {
    const decision = run('npm view lodash', root);

    bunTest.expect(decision.kind).toBe('warn');
    bunTest.expect(decision.rule).toBe('consider-bun-info');
    bunTest.expect(decision.message).toContain('bun info');
  });

  bunTest.test('npm pack is exempt only for a registry spec', () => {
    bunTest.expect(run('npm pack lodash@4', root).kind).toBe('allow');
    bunTest.expect(run('npm pack', root).kind).toBe('deny');
    bunTest.expect(run('npm pack ./local-dir', root).kind).toBe('deny');
  });

  bunTest.test('install-style subcommands still deny', () => {
    bunTest.expect(run('npm install lodash', root).kind).toBe('deny');
    bunTest.expect(run('npm run build', root).kind).toBe('deny');
  });

  bunTest.test('a later denied segment is not hidden by an exempt one', () => {
    bunTest.expect(run('npm whoami && npm install', root).kind).toBe('deny');
  });

  bunTest.test('exemptSubcommands is configurable', () => {
    const list: readonly ToolPolicy[] = [
      {
        rule: 'x',
        executables: ['npm'],
        action: 'deny',
        message: 'm',
        exemptSubcommands: ['audit'],
      },
    ];

    bunTest.expect(run('npm audit', root, list).kind).toBe('allow');
    bunTest.expect(run('npm view lodash', root, list).kind).toBe('deny');
  });
});

const loadPolicy = (policy: Record<string, unknown>) => {
  const file = path.join(root, 'config.json');

  writeFileSync(file, JSON.stringify({ toolPolicies: [policy] }));

  return Effect.runPromise(loadConfigResult(file));
};

bunTest.describe('config schema', () => {
  const base = { rule: 'r', executables: ['npm'], action: 'deny', message: 'm' };

  bunTest.test('accepts the new keys and the old shape', async () => {
    const legacy = await loadPolicy(base);

    const extended = await loadPolicy({
      ...base,
      unlessProject: ['pnpm'],
      exemptSubcommands: ['view'],
    });

    bunTest.expect(legacy.ok).toBe(true);
    bunTest.expect(extended.ok).toBe(true);
  });

  bunTest.test('rejects an unknown manager and an unknown key', async () => {
    const manager = await loadPolicy({ ...base, unlessProject: ['cargo'] });
    const key = await loadPolicy({ ...base, unlessProjects: ['pnpm'] });

    bunTest.expect(manager.ok).toBe(false);
    bunTest.expect(key.ok).toBe(false);
  });
});
