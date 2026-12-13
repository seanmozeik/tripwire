import * as bunTest from 'bun:test';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

const check = (source: string, cwd: string) =>
  decideBash(`python3 - <<'PY'\n${source}\nPY`, {}, { cwd });

const fixture = (run: (dir: string) => void) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'tripwire-glob-'));

  try {
    mkdirSync(path.join(directory, 'logs', 'sub'), { recursive: true });
    writeFileSync(path.join(directory, 'logs', 'good.log'), 'sample');
    writeFileSync(path.join(directory, 'logs', 'sub', 'notes.log'), 'sample');
    writeFileSync(path.join(directory, 'logs', '.hidden.log'), 'sample');
    run(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
};

bunTest.test.each([
  ['glob.glob("./logs/*.log")', ['./logs/good.log']],
  ['glob.glob("./logs/*/")', ['./logs/sub/']],
  [
    'glob.glob("logs/**",recursive=True)',
    ['logs/', 'logs/sub', 'logs/sub/notes.log', 'logs/good.log'],
  ],
  ['glob.glob("**",root_dir="logs",recursive=True)', ['good.log', 'sub', 'sub/notes.log']],
  ['glob.glob("**/",root_dir="logs",recursive=True)', ['sub/']],
  ['glob.glob("./*.log",root_dir="logs")', ['./good.log']],
  ['glob.iglob("*.log",root_dir=Path("logs"))', ['good.log']],
  ['glob.glob("*.log",root_dir="logs",include_hidden=True)', ['.hidden.log', 'good.log']],
  ['glob.iglob("**/*.log",root_dir="logs",recursive=True)', ['good.log', 'sub/notes.log']],
  ['glob.iglob("**/*.log",root_dir="logs",recursive=False)', ['sub/notes.log']],
  ['glob.glob("good.log",root_dir="logs")', ['good.log']],
] satisfies [string, string[]][])(
  'preserves Python glob return names for %s',
  (expression, expected) => {
    fixture((dir) => {
      const source = `from pathlib import Path\nimport glob\nfor p in ${expression}: open(p).read()`;
      const report = analyzeCode('python', source, [], dir);
      bunTest.expect(report.gap).toBeNull();

      const paths = report.operations.flatMap((item) =>
        item.kind === 'read' && item.listing === undefined ? [item.path] : [],
      );

      bunTest.expect([...new Set(paths)].toSorted()).toEqual(expected.toSorted());
      bunTest.expect(check(source, dir).kind).toBe('allow');
    });
  },
);

bunTest.test('directory branches inspect every possible listing and destination', () => {
  fixture((dir) => {
    const source =
      'import glob,os\nos.chdir("logs" if input() else "logs/sub")\nfor p in glob.glob("*.log"):open(p)';

    const decision = check(source, dir);
    bunTest.expect(decision.kind, decision.message).toBe('allow');
    symlinkSync('../../.env', path.join(dir, 'logs', 'sub', 'redirect.log'));
    bunTest.expect(check(source, dir).kind).toBe('deny');
  });
});

bunTest.test(
  'a returned name is checked in the directory of use as well as the directory searched',
  () => {
    fixture((dir) => {
      symlinkSync('.env', path.join(dir, 'good.log'));
      const source = 'import glob\nfor p in glob.glob("*.log",root_dir="logs"):open(p)';
      bunTest.expect(check(source, dir).kind).toBe('deny');
      bunTest.expect(check(source.replace('open(p)', 'open("logs/"+p)'), dir).kind).toBe('allow');
    });
  },
);

bunTest.test.each([
  'print(glob.glob("*",root_dir=".ssh"))',
  'print(glob.glob("*.log",dir_fd=3))',
  'print(glob.glob("*.log",include_hidden=input()))',
  'print(glob.glob("*",root_dir=input()))',
  'for f in glob.glob("*", root_dir="logs",include_hidden=True): open("logs/"+f)',
  'names=glob.iglob("*.log",root_dir="logs")\nopen("logs/new.log","w")\nfor f in names:open(f)',
])('blocks unverified and protected glob targets %#', (statement) => {
  fixture((dir) => {
    symlinkSync('../.env', path.join(dir, 'logs', '.private'));
    bunTest.expect(check(`import glob\n${statement}`, dir).kind).toBe('deny');
  });
});
