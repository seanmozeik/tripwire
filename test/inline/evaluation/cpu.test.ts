import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';
import { selectCpuClock } from '../../../src/lib/code/evaluation/cpu';
import { inspectionClockFixtures } from '../../fixtures/inspection-clock';

const processClock = () => ({ user: 201_000, system: 50_000 });

bunTest.test(
  'the inspection clock excludes concurrent CPU and forwards the previous reading',
  () => {
    let thread = 100;

    const clock = selectCpuClock({
      cpuUsage: processClock,
      threadCpuUsage: (previous) => ({ user: thread - (previous?.user ?? 0), system: 0 }),
    });

    const started = clock();
    thread += 400;
    bunTest.expect(started.user).toBe(100);
    bunTest.expect(clock(started)).toEqual({ user: 400, system: 0 });
  },
);

bunTest.test('older runtimes and unsupported stubs retain the process CPU guard', () => {
  const missing = selectCpuClock({ cpuUsage: processClock });

  const stub = selectCpuClock({
    cpuUsage: processClock,
    threadCpuUsage() {
      throw new Error('unsupported');
    },
  });

  bunTest.expect(missing()).toEqual(processClock());
  bunTest.expect(stub()).toEqual(processClock());
});

for (const fixture of inspectionClockFixtures) {
  bunTest.test(fixture.name, () => {
    const result = decideBash(fixture.command, {}, { cwd: '/tripwire-policy-fixture' });
    bunTest.expect(result.kind, result.message).toBe(fixture.allowed ? 'allow' : 'deny');

    if (!fixture.allowed) {
      bunTest.expect(result.rule).toBe('read-env');
    }
  });
}
