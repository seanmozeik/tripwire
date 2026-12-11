import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

bunTest.describe('rollout friction fixes', () => {
  bunTest.test('updates PWD after cd so $PWD-based executables and paths resolve', () => {
    const decision = decideBash(
      'cd /tmp && O=$PWD/tool && $O --version',
      {},
      { cwd: '/workspace' },
    );

    bunTest.expect(decision.kind).toBe('allow');
  });

  bunTest.test('allows Python Ellipsis literals in inline scripts', () => {
    const decision = decideBash("python3 -c 'x = ...; print(x is Ellipsis)'", {}, { cwd: '/tmp' });

    bunTest.expect(decision.kind).toBe('allow');
  });

  bunTest.test('allows standard JavaScript C-style for loops in inline scripts', () => {
    const decision = decideBash(
      "node -e 'let sum = 0; for (let i = 0; i < 5; i++) { sum += i; } console.log(sum);'",
      {},
      { cwd: '/tmp' },
    );

    bunTest.expect(decision.kind).toBe('allow');
  });

  bunTest.test('combinedShortFlagsIncludeAll warns on rg -rn but not standalone rg -r', () => {
    const config = {
      toolPolicies: [
        {
          rule: 'rg-r-is-replace',
          executables: ['rg'],
          action: 'warn' as const,
          message: 'Remove -r when you mean recursive search.',
          match: { combinedShortFlagsIncludeAll: ['r'] },
        },
      ],
    };

    const standalone = decideBash("rg -o 'account: ([0-9a-f]+)' -r '$1' file.ts", config, {
      cwd: '/tmp',
    });

    bunTest.expect(standalone.kind).toBe('allow');

    const combined = decideBash('rg -rn "HELP_CAPS" src/', config, { cwd: '/tmp' });
    bunTest.expect(combined.kind).toBe('warn');
    bunTest.expect(combined.rule).toBe('rg-r-is-replace');
  });
});
