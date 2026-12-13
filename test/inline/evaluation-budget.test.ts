import * as bunTest from 'bun:test';

import { analyzeCode } from '../../src/lib/code/analyze';
import { Scopes } from '../../src/lib/code/scope';
import { parseCode } from '../../src/lib/code/syntax';

bunTest.test('nested literal loops with calls stop within a bounded amount of CPU work', () => {
  const values = Array.from({ length: 128 }, (_, index) => index + 1).join(',');
  const source = `def f(x):\n return x + 1\nt = 0\nfor a in [${values}]:\n for b in [${values}]:\n  t = f(a) + f(b) + a * b`;
  const report = analyzeCode('python', source, [], '/tripwire-policy-fixture');
  bunTest.expect(report.gap).toContain('budget');
});

bunTest.test('returned closures retain state and released call frames do not accumulate', () => {
  const scopes = new Scopes();
  const root = scopes.create();
  const captured = scopes.create(root);
  captured.set('target', { kind: 'string', value: '/tmp/example' });
  root.set('closure', {
    kind: 'closure',
    scope: captured,
    parameters: [],
    body: parseCode('python', 'pass'),
    expression: false,
  });
  scopes.release(captured);

  for (let index = 0; index < 1000; index += 1) {
    const frame = scopes.create(root);
    scopes.release(frame);
  }

  const snapshot = scopes.snapshot();
  bunTest.expect(snapshot.size).toBe(2);
  bunTest.expect(snapshot.has(captured)).toBe(true);
  captured.set('target', { kind: 'string', value: '/' });
  Scopes.restore(snapshot);
  bunTest.expect(captured.get('target')).toEqual({ kind: 'string', value: '/tmp/example' });
  root.delete('closure');
  bunTest.expect(scopes.snapshot().size).toBe(1);
});

bunTest.test(
  'immutable builtins can be shadowed and restored without leaking across analyses',
  () => {
    const cwd = '/tripwire-policy-fixture';
    const source = 'if input_flag:\n open = print\nopen("notes.txt")';
    const shadowed = analyzeCode('python', `input_flag = 1\n${source}`, [], cwd);
    bunTest.expect(shadowed.gap).not.toBeNull();

    const clean = analyzeCode(
      'python',
      'print([open for open in [1,2]])\nopen("notes.txt")',
      [],
      cwd,
    );

    bunTest.expect(clean.gap).toBeNull();
    bunTest.expect(clean.operations).toMatchObject([{ kind: 'read', path: 'notes.txt' }]);
  },
);

bunTest.test('large callback pipelines still inspect the final file', () => {
  const files = Array.from({ length: 95 }, (_, i) => `file-${String(i)}.txt`);
  files.push('last.txt');
  const names = JSON.stringify(files);
  const cwd = '/tripwire-policy-fixture';

  const js = analyzeCode(
    'javascript',
    `const fs=require("fs"); ${names}.map(p=>fs.readFileSync(p,"utf8")).filter(r=>r.length)`,
    [],
    cwd,
  );

  const py = analyzeCode(
    'python',
    `def read(p):\n return open(p)\nfor name in ${names}:\n read(name)`,
    [],
    cwd,
  );

  for (const result of [js, py]) {
    bunTest.expect(result.gap).toBeNull();
    bunTest.expect(result.operations).toHaveLength(96);
    bunTest.expect(result.operations.at(-1)).toMatchObject({ kind: 'read', path: 'last.txt' });
  }
});
