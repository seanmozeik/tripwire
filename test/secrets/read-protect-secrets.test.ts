import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { readProtect } from '../../src/rules/read-protect';

// Fictional trees only. `scratch` sits under a temporary root. `project` sits
// beside the tests, outside every temporary root.
let scratch = '';
let project = '';

const touch = (file: string): string => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, '{}');

  return file;
};

const kind = (file: string): string => readProtect({ file_path: file }).kind;

bunTest.beforeEach(() => {
  scratch = mkdtempSync(path.join(tmpdir(), 'tripwire-scratch-'));
  project = mkdtempSync(path.join(import.meta.dir, 'tmp-project-'));
});

bunTest.afterEach(() => {
  rmSync(scratch, { force: true, recursive: true });
  rmSync(project, { force: true, recursive: true });
});

bunTest.describe('read-protect secrets.json under a temporary tree', () => {
  bunTest.test('allows a secrets.json scratch file under the temp dir', () => {
    bunTest.expect(kind(touch(path.join(scratch, 'secrets.json')))).toBe('allow');
  });

  bunTest.test('allows a secrets.json scratch file under /tmp', () => {
    const dir = mkdtempSync('/tmp/tripwire-scratch-');

    try {
      bunTest.expect(kind(touch(path.join(dir, 'nested', 'secrets.json')))).toBe('allow');
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });

  bunTest.test('still denies secrets.json in a project directory', () => {
    bunTest.expect(kind(touch(path.join(project, 'secrets.json')))).toBe('deny');
    bunTest.expect(kind('/Users/example/project/secrets.json')).toBe('deny');
  });

  bunTest.test('still denies the other secrets file names under a temp tree', () => {
    for (const name of [
      'secrets.yaml',
      'secrets.yml',
      'secrets.toml',
      'secrets.env',
      'secret.json',
    ]) {
      bunTest.expect(kind(touch(path.join(scratch, name))), name).toBe('deny');
    }
  });

  bunTest.test('still denies real credential files under a temp tree', () => {
    for (const name of ['.env', '.env.local', '.dev.vars', 'id_rsa', 'id_ed25519', 'server.pem']) {
      bunTest.expect(kind(touch(path.join(scratch, name))), name).toBe('deny');
    }

    bunTest.expect(kind(touch(path.join(scratch, '.ssh', 'secrets.json')))).toBe('deny');
    bunTest.expect(kind(touch(path.join(scratch, '.aws', 'credentials')))).toBe('deny');
  });

  bunTest.test('denies a temp-path link to a project secrets.json', () => {
    const target = touch(path.join(project, 'secrets.json'));
    const link = path.join(scratch, 'secrets.json');
    symlinkSync(target, link);

    bunTest.expect(kind(link)).toBe('deny');
  });

  bunTest.test('denies a file reached through a linked temp directory', () => {
    touch(path.join(project, 'secrets.json'));
    const linkedDir = path.join(scratch, 'linked');
    symlinkSync(project, linkedDir);

    bunTest.expect(kind(path.join(linkedDir, 'secrets.json'))).toBe('deny');
  });

  bunTest.test('denies a dot-dot path that leaves the temp tree', () => {
    const target = touch(path.join(project, 'secrets.json'));
    const escaped = `/tmp/..${target}`;

    bunTest.expect(kind(escaped)).toBe('deny');
    bunTest.expect(kind(path.join(scratch, '..', '..', '..', '..', '..', target))).toBe('deny');
  });

  bunTest.test('denies a secrets.json link whose real name differs', () => {
    const target = touch(path.join(scratch, 'notes.txt'));
    const link = path.join(scratch, 'secrets.json');
    symlinkSync(target, link);

    bunTest.expect(kind(link)).toBe('deny');
  });

  bunTest.test('denies lookalike temp prefixes and missing files', () => {
    bunTest.expect(kind('/tmpx/secrets.json')).toBe('deny');
    bunTest.expect(kind('/private/tmpx/secrets.json')).toBe('deny');
    bunTest.expect(kind(path.join(scratch, 'absent', 'secrets.json'))).toBe('deny');
  });
});
