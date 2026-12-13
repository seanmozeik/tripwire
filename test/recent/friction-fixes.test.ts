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

  bunTest.test('tracks directories created by plain mkdir (including -m) for later cd', () => {
    const decision = decideBash(
      'mkdir -m 700 /tmp/tw-plain-mkdir-test && cd /tmp/tw-plain-mkdir-test && printf hi > a.txt',
      {},
      { cwd: '/tmp' },
    );

    bunTest.expect(decision.kind).toBe('allow');
  });

  bunTest.test('allows static brace expansion pathspecs in git archive', () => {
    const decision = decideBash(
      'git archive HEAD app/scripts/{a,b}.js app/lib/{c,d}.ts',
      {},
      { cwd: '/tmp' },
    );

    bunTest.expect(decision.kind).toBe('allow');

    const unsafe = decideBash('git archive HEAD --{remote,exec}=evil', {}, { cwd: '/tmp' });
    bunTest.expect(unsafe.kind).toBe('deny');
  });

  bunTest.test('allows Python dict unpacking (**d) with inert data', () => {
    const decision = decideBash(
      'python3 -c \'a = {"x": 1}; b = {**a, "y": 2}; print(b)\'',
      {},
      { cwd: '/tmp' },
    );

    bunTest.expect(decision.kind).toBe('allow');
  });

  bunTest.test('allows subprocess.run with inert input= keyword argument', () => {
    const decision = decideBash(
      'python3 -c \'import subprocess; r = subprocess.run(["git", "status"], input="hello", text=True, capture_output=True); print(r.stdout)\'',
      {},
      { cwd: '/tmp' },
    );

    bunTest.expect(decision.kind).toBe('allow');
  });
});
