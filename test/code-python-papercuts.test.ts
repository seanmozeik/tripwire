import * as bunTest from 'bun:test';

import { decide } from '../src/dispatch';
import { analyzeCode } from '../src/lib/code/analyze';

bunTest.describe('Python data operation regressions', () => {
  bunTest.test.each([
    's="abc"; print(s[0:2].replace("a", "b"))',
    's="abc"; print(s[1].upper())',
    'import sys; s=sys.stdin.read(); print(s[:].replace("a", "b"))',
    'print(("a" if True else "b").replace("a", "c"))',
    'print([s for s in ["a", "b"] if s in ["a"]])',
    'from collections import Counter; print(Counter(["a", "a"]).most_common(1))',
    'import collections; c=collections.Counter(); print(c.most_common()); print(c["a"])',
    'from collections import Counter; import json; print(Counter(json.loads("[]")).most_common())',
  ])('accepts inert data: %s', (source) => {
    bunTest.expect(analyzeCode('python', source, [], '/tripwire-policy-fixture').gap).toBeNull();
  });

  bunTest.test('records effects in both expression branches', () => {
    const report = analyzeCode(
      'python',
      'import os; os.unlink("dist/a") if True else os.unlink("/protected")',
      [],
      '/tripwire-policy-fixture',
    );

    bunTest.expect(report.gap).toBeNull();
    bunTest
      .expect(report.operations.map((operation) => operation.kind))
      .toEqual(['delete', 'delete']);
    bunTest
      .expect(report.operations)
      .toEqual([
        bunTest.expect.objectContaining({ path: 'dist/a' }),
        bunTest.expect.objectContaining({ path: '/protected' }),
      ]);
  });

  bunTest.test.each([
    ['import os; os.unlink("a" if True else "/protected")', 'a'],
    ['import os; os.unlink("/protected"[0:3])', '/pr'],
  ] as const)('checks the resolved deletion target of %s', (code, target) => {
    const cwd = '/tripwire-policy-fixture';
    const report = analyzeCode('python', code, [], cwd);

    bunTest.expect(report.gap).toBeNull();
    bunTest
      .expect(report.operations)
      .toEqual([bunTest.expect.objectContaining({ kind: 'delete', path: target })]);

    const verdict = decide({
      hook_event_name: 'PreToolUse',
      tool_name: 'python',
      cwd,
      tool_input: { code },
    });

    bunTest.expect(verdict.kind).toBe('deny');
    bunTest.expect(verdict.message).toContain('delete outside a verified safe scope');
  });

  bunTest.test.each([
    'from collections import Counter; import os; Counter(os.unlink)',
    'from collections import Counter; import os; Counter([]).most_common(os.unlink)',
    'import collections; collections.defaultdict(print)',
    'import os; print("a" if True else os.system("id"))',
    'import os; print("a" if os.system("id") else "b")',
    'import os; print("abc"[:os.system("id")])',
  ])('does not authorize effects through data: %s', (source) => {
    bunTest
      .expect(analyzeCode('python', source, [], '/tripwire-policy-fixture').gap)
      .not.toBeNull();
  });
});
