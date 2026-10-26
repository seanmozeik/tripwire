import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const cwd = '/tripwire-policy-fixture';

bunTest.describe('numeric Git rename limits', () => {
  bunTest.test.each(['0', '1', '20000', '2147483647'])(
    'allows an explicit merge rename limit of %s',
    (value) => {
      const decision = decideBash(
        `git -c merge.renameLimit=${value} merge-tree --write-tree --name-only HEAD HEAD`,
        {},
        { cwd },
      );

      bunTest.expect(decision.kind, decision.message).toBe('allow');
    },
  );

  bunTest.test('normalizes the key case and attached -c syntax', () => {
    const decision = decideBash('git -cMERGE.renameLimit=20000 status --short', {}, { cwd });

    bunTest.expect(decision.kind, decision.message).toBe('allow');
  });

  bunTest.test.each(['', '-1', '1.5', 'NaN', '2147483648', '20000k', 'run-me'])(
    'rejects an unverified rename-limit value %s',
    (value) => {
      const decision = decideBash(`git -c merge.renameLimit=${value} status`, {}, { cwd });

      bunTest.expect(decision.kind).toBe('deny');
    },
  );

  bunTest.test.each([
    'git -c core.sshCommand="sh /tmp/unreviewed.sh" fetch origin',
    'git -c merge.driver="sh /tmp/unreviewed.sh" status',
    'git -c merge.renameLimit=20000 -c core.fsmonitor="sh /tmp/unreviewed.sh" status',
    'git -c merge.renameLimit="$LIMIT" status',
    'git -c merge.renameLimit status',
  ])('keeps executable settings and unknown values blocked: %s', (command) => {
    bunTest.expect(decideBash(command, {}, { cwd }).kind).toBe('deny');
  });
});
