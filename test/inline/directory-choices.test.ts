import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decide, decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';
import { joinedDirectories } from '../../src/lib/working-directories';

const root = mkdtempSync(path.join(tmpdir(), 'inline-directories-'));

bunTest.beforeAll(() => {
  for (const directory of ['first', 'second', 'last']) {
    mkdirSync(path.join(root, directory, 'nested'), { recursive: true });
  }

  symlinkSync('.env', path.join(root, 'last', 'note'));
  symlinkSync('.env', path.join(root, 'last', 'nested', 'note'));
});

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const shell = (runner: string, source: string): string =>
  decideBash(`${runner} - <<'SRC'\n${source}\nSRC`, {}, { cwd: root }).kind;

bunTest.test.each([
  [
    'python3',
    'import os\nif True: os.chdir("first")\nelse: os.chdir("second")\nopen("note").read()',
  ],
  [
    'python3',
    'import os\nfrom pathlib import Path\nos.chdir(Path("first") if True else Path("second"))\n(Path.cwd()/"note").read_text()',
  ],
  [
    'python3',
    'import os\nos.chdir("first" if True else "second")\nos.chdir("nested")\nopen(os.path.abspath("note")).read()',
  ],
  [
    'python3',
    'import subprocess\nsubprocess.run(["cat", "note"], cwd="first" if True else "second")',
  ],
  [
    'node',
    'if (true) process.chdir("first");else process.chdir("second"); require("fs").readFileSync("note")',
  ],
  [
    'node',
    'process.chdir(Date.now()?"first":"second"); require("fs").readFileSync(require("path").resolve("note"))',
  ],
  [
    'node',
    'require("child_process").execFileSync("cat",["note"],{cwd:Date.now()?"first":"second"})',
  ],
])('every possible directory reaches file policy in %s: %s', (runner, source) => {
  bunTest.expect(shell(runner, source)).toBe('allow');

  for (const directory of ['first', 'second']) {
    bunTest.expect(shell(runner, source.replace(directory, 'last'))).toBe('deny');
  }
});

bunTest.test('Code Mode distributes commands across absolute workdir choices', () => {
  const check = (other: string): string =>
    decide({
      hook_event_name: 'PreToolUse',
      tool_name: 'functions.exec',
      cwd: root,
      tool_input: `await tools.exec_command({cmd:"cat note",workdir:Date.now()?${JSON.stringify(path.join(root, 'first'))}:${JSON.stringify(other)}})`,
    }).kind;

  bunTest.expect(check(path.join(root, 'second'))).toBe('allow');
  bunTest.expect(check(path.join(root, 'last'))).toBe('deny');
  bunTest.expect(check('second')).toBe('deny');
});

bunTest.test('unknown and overflowing directory sets cannot prove a relative read', () => {
  const many = Array.from({ length: 17 }, (_, i) => `/dir-${String(i)}`);
  bunTest.expect(joinedDirectories(many)).toBeNull();
  bunTest.expect(joinedDirectories([many.slice(0, 16), many[0] ?? '/'])).toEqual(many.slice(0, 16));
  bunTest.expect(joinedDirectories(['/tmp', null])).toBeNull();

  const source = 'import os\nif True: os.chdir("/tmp")\n';

  bunTest
    .expect(analyzeCode('python', `${source}open("note").read()`, [], null).gap)
    .toContain('working directory');
  bunTest
    .expect(analyzeCode('python', `${source}os.chdir("/")\nopen("note").read()`, [], null).gap)
    .toBeNull();
  bunTest
    .expect(
      analyzeCode(
        'python',
        `${source}from pathlib import Path\nPath("/tmp/note").resolve()`,
        [],
        null,
      ).gap,
    )
    .toBeNull();
});

const choose = (first: string, second: string): string =>
  shell(
    'python3',
    `import os, subprocess\nsubprocess.run(["cat","note"],cwd="${first}" if os.path.exists("flag") else "${second}")`,
  );

bunTest.test('runtime conditions on cwd protect every candidate for Python child processes', () => {
  bunTest.expect(choose('first', 'second')).toBe('allow');
  bunTest.expect(choose('last', 'first')).toBe('deny');
  bunTest.expect(choose('second', 'last')).toBe('deny');
});
