import * as bunTest from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

const quote = (value: string): string => `'${value.replaceAll("'", String.raw`'\''`)}'`;

bunTest.describe('recent filesystem path provenance', () => {
  let root: string;

  bunTest.beforeEach(() => {
    root = mkdtempSync(path.join(tmpdir(), 'tripwire-path-provenance-'));
    mkdirSync(path.join(root, 'scripts', 'nested'), { recursive: true });
    writeFileSync(path.join(root, 'scripts', 'a.ts'), 'fixture');
    writeFileSync(path.join(root, 'scripts', 'b.ts'), 'fixture');
    writeFileSync(path.join(root, 'scripts', 'nested', 'c.ts'), 'fixture');
    writeFileSync(path.join(root, 'scripts', '.env'), 'fixture, not a secret');
  });

  bunTest.afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  const python = (source: string) =>
    decideBash(`python3 -I -c ${quote(source)}`, {}, { cwd: root });

  const js = (source: string) => decideBash(`node -e ${quote(source)}`, {}, { cwd: root });

  bunTest.test.each([
    'for p in Path("scripts").glob("*.ts"):\n print(p.read_text())',
    'for p in sorted(Path("scripts").rglob("*.ts")):\n print(p.is_file(), p.relative_to("scripts"), p.name)',
    String.raw`print("\n".join(p.name for p in Path("scripts").iterdir()))`,
    'print(next(Path("scripts").glob("*.ts")).read_text())',
    'for p in list(Path("scripts").glob("*.ts")):\n print(p.read_bytes())',
  ])('retains checked paths for %s', (body) => {
    const result = python(`from pathlib import Path\n${body}`);
    bunTest.expect(result.kind, result.message).toBe('allow');
  });

  bunTest.test('records every recursive match and no invented path', () => {
    const report = analyzeCode(
      'python',
      'from pathlib import Path\nfor p in Path("scripts").rglob("*.ts"):\n print(p.read_text())',
      [],
      root,
    );

    bunTest.expect(report.gap).toBeNull();
    bunTest
      .expect(
        report.operations
          .filter((op) => op.kind === 'read' && op.listing === undefined)
          .map((op) => ('path' in op ? op.path : '')),
      )
      .toEqual(['scripts/a.ts', 'scripts/b.ts', 'scripts/nested/c.ts']);
  });

  bunTest.test('keeps content protection through a glob and a symlink', () => {
    symlinkSync('.env', path.join(root, 'scripts', 'alias.ts'));

    const result = python(
      'from pathlib import Path\nfor p in Path("scripts").glob("*.ts"):\n print(p.read_text())',
    );

    bunTest.expect(result.kind).toBe('deny');
    bunTest
      .expect(
        python(
          'from pathlib import Path\nfor p in Path("scripts").glob(".env"):\n print(p.read_text())',
        ).kind,
      )
      .toBe('deny');

    for (const selection of [
      'next(Path("scripts").glob("*.ts"))',
      'list(Path("scripts").glob("*.ts"))[0]',
      'sorted(Path("scripts").glob("*.ts"), reverse=True)[0]',
    ]) {
      bunTest
        .expect(python(`from pathlib import Path\nprint(${selection}.read_text())`).kind)
        .toBe('deny');
    }
  });

  bunTest.test('literal glob paths use the filesystem case semantics', () => {
    symlinkSync('.env', path.join(root, 'scripts', 'CAPS.TS'));
    const actualMatch = existsSync(path.join(root, 'scripts', 'caps.ts'));

    const result = python(
      'from pathlib import Path\nfor p in Path("scripts").glob("caps.ts"):\n print(p.read_text())',
    );

    bunTest.expect(result.kind).toBe(actualMatch ? 'deny' : 'allow');

    const spelling = existsSync(path.join(root, 'SCRIPTS', 'a.ts'))
      ? 'SCRIPTS/a.ts'
      : 'scripts/a.ts';

    const nested = python(
      `from pathlib import Path\nfor p in Path(".").glob("${spelling}"):\n print(p.read_text())`,
    );

    bunTest.expect(nested.kind, nested.message).toBe('allow');
  });

  bunTest.test('metadata is distinct from content reads', () => {
    for (const source of [
      'import os; print(os.stat("scripts/.env").st_ino, os.path.lexists("scripts/.env"))',
      'from pathlib import Path; print(Path("scripts/.env").is_file())',
    ]) {
      const result = python(source);
      bunTest.expect(result.kind, result.message).toBe('allow');
    }

    bunTest.expect(python('print(open("scripts/.env").read())').kind).toBe('deny');

    const result = decideBash(
      `node --input-type=module -e ${quote('import { access } from "node:fs/promises"; await access("scripts/.env"); console.log("exists")')}`,
      {},
      { cwd: root },
    );

    bunTest.expect(result.kind, result.message).toBe('allow');
  });

  bunTest.test('expands only the current user home and still checks later reads', () => {
    const result = python('import os; print(os.path.expanduser("~/dev/vault"))');
    bunTest.expect(result.kind, result.message).toBe('allow');
    bunTest
      .expect(python('import os; print(open(os.path.expanduser("~/.ssh/id_rsa")).read())').kind)
      .toBe('deny');
    bunTest
      .expect(python('import os; print(os.path.expanduser("~another-user/file"))').kind)
      .toBe('deny');
  });

  bunTest.test('does not trust filenames read from file contents', () => {
    bunTest
      .expect(
        python(
          'from pathlib import Path\nfor p in Path("scripts").glob("*.ts"):\n print(Path(p.read_text()).read_text())',
        ).kind,
      )
      .toBe('deny');
  });

  bunTest.test('allows content edits without allowing changes to the matching set', () => {
    const edit = python(
      'from pathlib import Path\nfor p in Path("scripts").glob("*.ts"):\n p.write_text(p.read_text().replace("fixture", "updated"))',
    );

    bunTest.expect(edit.kind, edit.message).toBe('allow');

    for (const mutation of [
      'Path("scripts/new.ts").write_text("fixture")',
      'Path("scripts/new.ts").symlink_to(".env")',
      'Path("scripts/b.ts").unlink()',
    ]) {
      const result = python(
        `from pathlib import Path\npaths = Path("scripts").glob("*.ts")\n${mutation}\nfor p in paths:\n print(p.read_text())`,
      );

      bunTest.expect(result.kind, mutation).toBe('deny');
    }
  });

  bunTest.test('checks metadata callbacks and rejects effects in the callback', () => {
    const safe = js(
      'const fs=require("fs"); fs.access("scripts/a.ts", error => console.log(error));',
    );

    bunTest.expect(safe.kind, safe.message).toBe('allow');
    bunTest
      .expect(
        js(
          'const fs=require("fs"); fs.access("scripts/a.ts", error => fs.readFileSync("scripts/.env"));',
        ).kind,
      )
      .toBe('deny');
  });

  bunTest.test('does not apply Bun-only glob negation to Python patterns', () => {
    symlinkSync('.env', path.join(root, 'scripts', '!unsafe.ts'));
    bunTest
      .expect(
        python(
          'from pathlib import Path\nfor p in Path("scripts").glob("!*.ts"):\n print(p.read_text())',
        ).kind,
      )
      .toBe('deny');
  });

  bunTest.test('fails closed above the listing budget', () => {
    // The fixture already contains a.ts and b.ts. Add 1,023 names for
    // the first listing whose complete contents cannot be inspected.
    for (let index = 0; index < 1023; index += 1) {
      writeFileSync(path.join(root, 'scripts', `${index}.ts`), 'fixture');
    }

    const result = python(
      'from pathlib import Path\nfor p in Path("scripts").glob("*.ts"):\n print(p.read_text())',
    );

    bunTest.expect(result.kind).toBe('deny');
  });
});
