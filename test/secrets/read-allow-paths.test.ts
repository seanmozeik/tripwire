import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { Effect, Schema } from 'effect';

import { decide, decideBash } from '../../src/dispatch';
import { ConfigSchema } from '../../src/lib/config';
import { setReadAllowPaths } from '../../src/lib/read-allow-paths';

// Fictional trees only, beside the tests and outside every temporary root.
let root = '';
let seeds = '';
const configFor = (allowPaths: readonly string[]) => ({ readProtect: { allowPaths } });

let config = configFor([]);

const touch = (file: string): string => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, 'fake');

  return file;
};

const readKind = (file: string, withConfig: typeof config = config): string =>
  decide(
    {
      cwd: root,
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      tool_input: { file_path: file },
    },
    withConfig,
  ).kind;

const bashKind = (command: string): string => decideBash(command, config, { cwd: root }).kind;

const inlineKind = (file: string): string =>
  decideBash(`python3 -c 'print(open("${file}").read())'`, config, { cwd: root }).kind;

bunTest.beforeEach(() => {
  root = mkdtempSync(path.join(import.meta.dir, 'tmp-allow-'));
  seeds = path.join(root, 'environments');
  config = configFor([seeds]);
});

bunTest.afterEach(() => {
  rmSync(root, { force: true, recursive: true });
  setReadAllowPaths([]);
});

const decode = (value: unknown) =>
  Schema.decodeUnknownEffect(ConfigSchema)(value, { onExcessProperty: 'error' }).pipe(
    Effect.result,
    Effect.runSync,
  )._tag;

bunTest.describe('readProtect.allowPaths', () => {
  bunTest.test('allows a protected name under a listed prefix in every read path', () => {
    const file = touch(path.join(seeds, 'dev', 'credentials.json'));

    bunTest.expect(readKind(file)).toBe('allow');
    bunTest.expect(bashKind(`cat ${file}`)).toBe('allow');
    bunTest.expect(bashKind(`head -n 3 ${file}`)).toBe('allow');
    bunTest.expect(inlineKind(file)).toBe('allow');
  });

  bunTest.test('denies the same name outside the prefix and without config', () => {
    const outside = touch(path.join(root, 'other', 'credentials.json'));
    const inside = touch(path.join(seeds, 'credentials.json'));

    bunTest.expect(readKind(outside)).toBe('deny');
    bunTest.expect(bashKind(`cat ${outside}`)).toBe('deny');
    bunTest.expect(inlineKind(outside)).toBe('deny');
    bunTest.expect(readKind(inside, { readProtect: { allowPaths: [] } })).toBe('deny');
    bunTest.expect(readKind(`${seeds}-evil/credentials.json`)).toBe('deny');
  });

  bunTest.test('denies a symlink that escapes the prefix', () => {
    const secret = touch(path.join(root, 'private', 'credentials.json'));
    mkdirSync(seeds, { recursive: true });
    symlinkSync(secret, path.join(seeds, 'credentials.json'));
    symlinkSync(path.join(root, 'private'), path.join(seeds, 'linked'));

    bunTest.expect(readKind(path.join(seeds, 'credentials.json'))).toBe('deny');
    bunTest.expect(readKind(path.join(seeds, 'linked', 'credentials.json'))).toBe('deny');
    bunTest.expect(bashKind(`cat ${seeds}/linked/credentials.json`)).toBe('deny');
  });

  bunTest.test('denies a dot-dot escape from the prefix', () => {
    touch(path.join(root, 'private', 'credentials.json'));
    mkdirSync(seeds, { recursive: true });

    bunTest.expect(readKind(`${seeds}/../private/credentials.json`)).toBe('deny');
    bunTest.expect(bashKind(`cat ${seeds}/../private/credentials.json`)).toBe('deny');
  });

  bunTest.test('never unprotects key, cloud, and credential-store files', () => {
    for (const name of [
      '.ssh/config',
      '.ssh/credentials.json',
      'id_rsa',
      'id_ed25519.bak',
      '.aws/credentials',
      '.gnupg/credentials.json',
      '.git-credentials',
      '.netrc',
      'server.pem',
    ]) {
      const file = touch(path.join(seeds, name));

      bunTest.expect(readKind(file), name).toBe('deny');
      bunTest.expect(bashKind(`cat ${file}`), name).toBe('deny');
    }
  });

  bunTest.test('never unprotects the home .npmrc even when its target sits in the prefix', () => {
    bunTest.expect(readKind(path.join(homedir(), '.npmrc'))).toBe('deny');
  });

  bunTest.test('validates entries strictly', () => {
    const home = homedir();

    bunTest
      .expect(decode({ readProtect: { allowPaths: ['/srv/seeds', '~/seeds'] } }))
      .toBe('Success');
    bunTest.expect(decode({ readProtect: {} })).toBe('Success');

    for (const entry of [
      '/',
      home,
      `${home}/`,
      path.dirname(home),
      '~',
      '~/',
      'relative/seeds',
      '/srv/seeds/*',
      '/srv/*/seeds',
      '/srv/../etc',
      '/srv/seeds/../..',
      '',
    ]) {
      bunTest.expect(decode({ readProtect: { allowPaths: [entry] } }), entry).toBe('Failure');
    }

    bunTest
      .expect(decode({ readProtect: { allowPaths: ['/srv/seeds'], extra: 1 } }))
      .toBe('Failure');
    bunTest.expect(decode({ readProtect: { allowPaths: '/srv/seeds' } })).toBe('Failure');
  });
});

bunTest.describe('project .npmrc reads', () => {
  bunTest.test('reads a project-level .npmrc but not the home one', () => {
    const project = touch(path.join(root, 'project', '.npmrc'));

    bunTest.expect(readKind(project, { readProtect: { allowPaths: [] } })).toBe('allow');
    bunTest.expect(bashKind(`cat ${project}`)).toBe('allow');
    bunTest.expect(readKind(path.join(homedir(), '.npmrc'))).toBe('deny');
    bunTest.expect(readKind(path.join(homedir(), '.npmrc.bak'))).toBe('deny');
    bunTest.expect(bashKind(`cat ${homedir()}/.npmrc`)).toBe('deny');
  });
});
