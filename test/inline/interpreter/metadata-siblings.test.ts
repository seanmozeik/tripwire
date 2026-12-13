import * as bunTest from 'bun:test';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decide, decideBash } from '../../../src/dispatch';

let cwd = '';

const scan =
  "python3 - <<'PY'\nfrom pathlib import Path\nfor f in Path('.').glob('*.log'):print(f.read_text())\nPY";

const startup = "bun -e 'console.log(1)'";
const shell = (command: string) => decideBash(command, {}, { cwd });

const parallel = (command: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    cwd,
    tool_input: `await Promise.all(${JSON.stringify([command, startup])}.map(cmd=>tools.exec_command({cmd})))`,
  });

bunTest.beforeAll(() => {
  cwd = realpathSync(mkdtempSync(path.join(tmpdir(), 'tripwire-metadata-')));
  writeFileSync(path.join(cwd, 'note.log'), 'sample');
});

bunTest.afterAll(() => {
  rmSync(cwd, { recursive: true, force: true });
});

bunTest.test('a metadata and logging sequence around a Python directory read', () => {
  const cmd = `which -a tripwire tripwire-hook shim\n${scan}\ntail -3 note.log |cut -c1-110; stat --format='%a %n' .; git diff --check`;
  const result = shell(cmd);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  "stat --format='%a %n' .",
  "stat -f '%N %z' note.log",
  '/usr/bin/stat -f %N note.log',
  'gstat --format=%n note.log',
  'gsed -n 1p note.log',
  '/bin/echo hello',
  'realpath note.log',
  'readlink -f note.log',
  'dirname ./note.log',
  'basename ./note.log',
  'uname -a',
  'id -un',
  'whoami',
  'df -h .',
  'du -sh .',
  'command -v git',
  'command -V bun',
  'date',
  'date -u',
  'date -u +%F',
  'sort -rn note.log',
  'sort -u',
  'sed -n "1,10p" note.log',
  "sed -n '1p;4,9p' note.log",
  "sed -n -e '1,9p' -e '10,$p' note.log",
  "sed --quiet '3p' note.log",
])('metadata and line selection can accompany an inline script %s', (cmd) => {
  for (const result of [shell(`${cmd}; ${startup}`), shell(`${scan}\n${cmd}`), parallel(cmd)]) {
    bunTest.expect(result.kind, result.message).toBe('allow');
  }
});

bunTest.test.each([
  'stat note.log > bunfig.toml',
  'realpath . >> note.log',
  'readlink note.log | tee bunfig.toml',
  'command touch bunfig.toml',
  'command -p touch bunfig.toml',
  'date -s now',
  "sed -i '1p' note.log",
  "sed -n '1p' note.log -i",
  "sed -n '1p' -e 'w bunfig.toml' note.log",
  "sed -n -e '1p' note.log --in-place",
  "sed -n -e '1p' -e '2w bunfig.toml' note.log",
  "sed -n '1p;w bunfig.toml' note.log",
  'sed -n -f commands.sed note.log',
  "sed -n '1p' .env",
  'sed -n "$script" note.log',
  'sort -o bunfig.toml note.log',
  'sort -r -ooutput note.log',
  'sort --output=note.log file',
  'sort --compress-program=helper file',
  'sort --out=note.log file',
  'sort "$options" note.log',
  'du --files0-from=list',
  './stat note.log',
  'PATH=/tmp stat note.log',
  'PATH=/tmp; stat note.log',
  './echo text',
  '/tmp/ls note.log',
  './git status',
  './rg example note.log',
  './node -e "console.log(1)"',
  './mise ls',
  './sed -n 1p note.log',
  'unknown-program',
])('a writer, protected input or unresolved option still blocks %s', (cmd) => {
  for (const result of [shell(`${cmd}; ${startup}`), shell(`${scan}\n${cmd}`), parallel(cmd)]) {
    bunTest.expect(result.kind, result.message).toBe('deny');
  }
});
