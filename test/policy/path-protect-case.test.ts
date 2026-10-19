import * as bunTest from 'bun:test';
import { homedir } from 'node:os';
import path from 'node:path';

import { pathProtect } from '../../src/rules/path-protect';

const home = homedir();
const denied = (file: string): string => pathProtect({ file_path: file, content: 'x' }).kind;

bunTest.describe('case-insensitive protected paths', () => {
  bunTest.test.each([
    path.join(home, '.AWS/credentials'),
    path.join(home, '.NETRC'),
    '/tmp/work/.ENV',
    '/tmp/work/.Env',
    '/tmp/work/.ENV.local',
    '/tmp/work/.DEV.VARS',
    '/tmp/work/.GIT/CONFIG',
    '/tmp/work/.Git/Hooks/pre-commit',
    '/tmp/work/MISE.TOML',
    '/tmp/work/.ENVRC',
    '/tmp/work/ID_RSA',
    '/tmp/work/.SSH/authorized_keys',
  ])('denies %s', (file) => {
    bunTest.expect(denied(file)).toBe('deny');
  });

  bunTest.test.each([
    '/tmp/work/.git/modules/sub/hooks/pre-commit',
    '/tmp/work/.git/modules/a/b/config',
    '/tmp/work/.GIT/modules/sub/CONFIG',
  ])('denies a submodule git path %s', (file) => {
    bunTest.expect(denied(file)).toBe('deny');
  });

  bunTest.test.each([
    '/tmp/work/environment.ts',
    '/tmp/work/.environment',
    '/tmp/work/.git/modules/sub/HEAD',
    '/tmp/work/.github/config',
    '/tmp/work/docs/id_rsa_notes.md',
  ])('allows the neighbour %s', (file) => {
    bunTest.expect(denied(file)).toBe('allow');
  });
});
