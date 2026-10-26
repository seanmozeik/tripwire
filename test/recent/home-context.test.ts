import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const cwd = '/tripwire-policy-fixture';

bunTest.test.each([
  `HOME=/tmp/unverified-home python3 -I -c 'import os; print(open(os.path.expanduser("~/ordinary.txt")).read())'`,
  `env HOME=/tmp/unverified-home python3 -I -c 'import os; print(os.path.expanduser("~/ordinary.txt"))'`,
])('does not resolve a changed runtime home as the hook home: %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd }).kind).toBe('deny');
});

bunTest.test('a later HOME assignment does not change an earlier inline program', () => {
  const decision = decideBash(
    `python3 -I -c 'print(1)'; HOME=/tmp/unverified-home echo done`,
    {},
    { cwd },
  );

  bunTest.expect(decision.kind, decision.message).toBe('allow');
});
