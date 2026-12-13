import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decide } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;

const inspect = (command: string, cwd: string): string =>
  decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', cwd, tool_input: { command } }).kind;

bunTest.test('resolved paths use the shared filesystem target classification', () => {
  const cwd = mkdtempSync(path.join(tmpdir(), 'example-resolved-'));

  try {
    symlinkSync('a.txt', path.join(cwd, 'link'));
    symlinkSync('.env', path.join(cwd, 'private-link'));

    for (const method of ['resolve', 'readlink']) {
      const source = `from pathlib import Path; Path("link").${method}().write_text("example")`;
      bunTest.expect(inspect(`python3 -c ${quote(source)}`, cwd)).toBe('allow');
      bunTest
        .expect(inspect(`python3 -c ${quote(source.replace('"link"', '"private-link"'))}`, cwd))
        .toBe('deny');
    }

    const changed =
      'from pathlib import Path; Path("link").unlink(); Path("link").resolve().write_text("example")';

    bunTest.expect(inspect(`python3 -c ${quote(changed)}`, cwd)).toBe('deny');
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

bunTest.test('a parent segment after a link must resolve to the same directory', () => {
  const cwd = mkdtempSync(path.join(tmpdir(), 'inline-parent-'));

  try {
    mkdirSync(path.join(cwd, 'nested/subdir'), { recursive: true });
    symlinkSync('nested/subdir', path.join(cwd, 'alias'));
    symlinkSync('nested', path.join(cwd, 'sibling'));

    for (const [language, code] of [
      ['python', 'open("alias/../notes").read()'],
      ['javascript', 'require("fs").readFileSync("alias/../notes")'],
      [
        'python',
        "from pathlib import Path;print((Path('alias')/'..'/'notes').resolve().read_text())",
      ],
      ['javascript', 'const fs=require("fs");fs.readFileSync(fs.realpathSync("alias/../notes"))'],
      ['python', 'open("alias/../notes","w")'],
      ['javascript', 'require("fs").renameSync("source","alias/../notes")'],
    ] as const) {
      bunTest.expect(analyzeCode(language, code, [], cwd).gap, code).toContain('directory link');
      bunTest
        .expect(analyzeCode(language, code.replace('alias', 'sibling'), [], cwd).gap, code)
        .toBeNull();
    }

    for (const source of [
      'import os;os.chdir("alias/..");print(open("notes").read())',
      'import subprocess;subprocess.run(["cat","notes"],cwd="alias/..")',
    ]) {
      const report = analyzeCode('python', source, [], cwd);

      bunTest.expect(report.gap).toBeNull();
      bunTest.expect(report.operations[0]?.cwd).toBe(realpathSync(path.join(cwd, 'nested')));
    }

    bunTest.expect(analyzeCode('python', 'open("nested/../notes")', [], cwd).gap).toBeNull();
    bunTest
      .expect(
        analyzeCode(
          'javascript',
          'require("fs").readFileSync(require("path").join("alias","..","file"))',
          [],
          cwd,
        ).gap,
      )
      .toBeNull();
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
