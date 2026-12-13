import * as bunTest from 'bun:test';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';

const python = 'import glob,os\nfrom pathlib import Path\n';

const check = (dir: string, source: string) =>
  decideBash(`python3 - <<'PY'\n${python}${source}\nPY`, {}, { cwd: dir });

const fixture = (count: number, run: (dir: string, files: readonly string[]) => void) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'tripwire-listing-'));

  try {
    const files = Array.from(
      { length: count },
      (_, index) => `item-${String(index).padStart(4, '0')}.txt`,
    );

    for (const name of files) {
      writeFileSync(path.join(directory, name), 'example');
    }

    run(directory, files);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
};

const readers = [
  'for f in Path(".").iterdir():print(f.read_text())',
  'for f in sorted(Path(".").rglob("*.txt")):print(f.read_bytes())',
  'for f in glob.iglob("*.txt"):print(open(f).read())',
  'for f in os.listdir():print(open(f).read())',
  'for root,dirs,files in os.walk("."):\n for f in files:print(open(os.path.join(root,f)).read())',
];

bunTest.test('wide iterators visit all candidates including the final incomplete group', () => {
  fixture(129, (dir, files) => {
    for (const source of readers) {
      const report = analyzeCode('python', python + source, [], dir);
      bunTest.expect(report.gap).toBeNull();

      const inspected = report.operations.flatMap((item) =>
        item.kind === 'read' && item.listing === undefined ? [path.basename(item.path)] : [],
      );

      bunTest.expect([...new Set(inspected)].toSorted()).toEqual([...files]);
      bunTest.expect(check(dir, source).kind).toBe('allow');
    }

    const javascript =
      'const fs=require("fs");fs.readdirSync(".").map(n=>fs.readFileSync(n,"utf8"))';

    const node = () => decideBash(`node -e '${javascript}'`, {}, { cwd: dir });
    bunTest.expect(node().kind).toBe('allow');

    symlinkSync('../.env', path.join(dir, 'zzzz.txt'));

    for (const source of readers) {
      bunTest.expect(check(dir, source).rule).toBe('read-env');
    }

    bunTest.expect(node().rule).toBe('read-env');
  });
});

bunTest.test('names beyond the grouping budget permit only metadata until narrowed', () => {
  fixture(1024, (dir) => {
    const read = 'print([f.read_bytes() for f in Path(".").glob("*.txt")])';
    bunTest.expect(check(dir, read).kind).toBe('allow');
    writeFileSync(path.join(dir, 'zzzz.txt'), 'extra');
    bunTest.expect(check(dir, read).kind).toBe('deny');
    bunTest
      .expect(
        check(dir, 'print([f.parts[0] for f in Path(".").glob("*.txt") if f.is_file()])').kind,
      )
      .toBe('allow');
    bunTest.expect(check(dir, 'print(len(glob.glob("*.txt")))').kind).toBe('allow');
    bunTest.expect(check(dir, 'for n in glob.glob("*.txt"):open(n)').kind).toBe('deny');
    bunTest
      .expect(
        check(dir, 'for f in set(Path(".").iterdir()) & {Path("item-0000.txt")}:f.read_bytes()')
          .kind,
      )
      .toBe('allow');
    mkdirSync(path.join(dir, '.ssh'));
    bunTest.expect(check(dir, 'print(len(list(Path(".").rglob("*"))))').kind).toBe('deny');
  });
});

bunTest.test('glob search roots do not change the resolution of grouped names', () => {
  fixture(129, (dir) => {
    const parent = path.dirname(dir);
    const base = path.basename(dir);
    const source = `for n in glob.glob("*.txt",root_dir="${base}"):print(open(n).read())`;
    const report = analyzeCode('python', python + source, [], parent);
    bunTest.expect(report.gap).toBeNull();

    const matches = report.operations.flatMap((item) =>
      item.kind === 'read' && item.listing === undefined ? [item.path] : [],
    );

    bunTest.expect(new Set(matches).size).toBe(129);
    bunTest.expect(matches.every((name) => !name.includes('/'))).toBe(true);
  });
});

bunTest.test('group counts, aliases and new directory entries never establish a path', () => {
  fixture(129, (dir) => {
    for (const source of [
      'paths=glob.glob("*")\npaths.append(".env")\nfor f in paths:open(f)',
      'paths=glob.glob("*")\nalias=paths\nalias[0]=".env"\nfor f in paths:open(f)',
      'paths=list(Path(".").iterdir())\nopen("safe" if len(paths)==9 else ".env")',
      'paths=Path(".").iterdir()\nopen("created.txt","w")\nfor f in paths:f.read_text()',
      'for root,dirs,files in os.walk("."):dirs.append(".ssh")',
      'for f in Path(".").glob("*.txt"):open(input())',
    ]) {
      bunTest.expect(check(dir, source).kind, source).toBe('deny');
    }
  });
});

bunTest.test(
  'walk preserves root spelling and protects mutable directories in an oversized tree',
  () => {
    fixture(0, (dir) => {
      mkdirSync(path.join(dir, 'sub'));

      const report = analyzeCode(
        'python',
        `${python}for root,dirs,files in os.walk("."):open(root+"/info")`,
        [],
        dir,
      );

      bunTest.expect(report.gap).toBeNull();
      bunTest
        .expect(
          report.operations.some((item) => item.kind === 'read' && item.path === './sub/info'),
        )
        .toBe(true);

      for (let i = 0; i < 128; i += 1) {
        mkdirSync(path.join(dir, `entry-${i}`));
      }

      bunTest
        .expect(check(dir, 'for root,dirs,files in os.walk("."):print(root,len(files))').kind)
        .toBe('allow');
      bunTest
        .expect(check(dir, 'for root,dirs,files in os.walk("."):dirs.append(".ssh")').kind)
        .toBe('deny');
      bunTest
        .expect(check(dir, 'for root,dirs,files in os.walk("."):open(root+"/info")').kind)
        .toBe('deny');
    });
  },
);

bunTest.test('an unresolved root cannot hide a forbidden directory on another branch', () => {
  fixture(0, (dir) => {
    mkdirSync(path.join(dir, 'safe'));
    mkdirSync(path.join(dir, 'other', 'children', '.ssh'), { recursive: true });

    const source =
      'os.chdir("safe" if input() else "other")\nprint(list(Path("children").rglob("*")))';

    bunTest.expect(check(dir, source).kind).toBe('deny');
  });
});
