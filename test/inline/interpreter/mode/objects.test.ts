import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const inspect = (source: string, entry: unknown) => {
  const codeModeStore = new Map<string, unknown>([['saved', entry]]);

  return decide(
    {
      hook_event_name: 'PreToolUse',
      tool_name: 'functions.exec',
      tool_input: source,
      cwd: '/tripwire-policy-fixture',
    },
    {},
    { codeModeStore },
  );
};

const send = 'await tools.exec_command(load("saved"))';
const loop = 'for(const options of load("saved")) await tools.exec_command(options)';

bunTest.test('every loaded command and directory in a host snapshot reaches policy', () => {
  const good = { cmd: 'git status', workdir: '/tmp', max_output_tokens: 1000, login: false };
  const cleanup = { cmd: 'rm example.txt', workdir: '/tmp' };
  bunTest.expect(inspect(send, good).kind).toBe('allow');
  bunTest.expect(inspect(loop, [good, cleanup]).kind).toBe('allow');
  bunTest.expect(inspect(loop, [good, { ...cleanup, workdir: '/' }]).kind).toBe('deny');
  bunTest
    .expect(inspect(loop, [good, { ...good, cmd: 'cat .env' }]))
    .toMatchObject({ kind: 'deny', rule: 'bash-read-protect' });
  bunTest
    .expect(inspect('await tools.exec_command(load("saved").args)', { args: good }).kind)
    .toBe('allow');
  bunTest
    .expect(
      inspect('await tools.exec_command(load("saved").args)', {
        args: { ...good, cmd: 'git reset --hard' },
      }).kind,
    )
    .toBe('deny');
});

bunTest.test(
  'callback argument expressions are inspected even when the helper ignores them',
  () => {
    const call = 'const show=()=>text("ok");show(42,';
    bunTest.expect(inspect(`${call}load("saved"))`, 'abc').kind).toBe('allow');
    bunTest
      .expect(inspect(`${call}tools.exec_command(load("saved")))`, { cmd: 'cat .env' }).kind)
      .toBe('deny');

    const indirect =
      'const arguments=["pwd"];(function(){return tools.exec_command({cmd:arguments[0]})})("cat .env")';

    bunTest.expect(inspect(indirect, '').kind).toBe('deny');
  },
);

bunTest.test('a host entry never invokes JavaScript code during inspection', () => {
  let calls = 0;

  const method = () => {
    calls += 1;

    return 'pwd';
  };

  const getter = Object.defineProperty({}, 'cmd', { get: method, enumerable: true });

  const proxy = new Proxy(
    { cmd: 'pwd' },
    {
      get: method,
      ownKeys: () => {
        calls += 1;

        return ['cmd'];
      },
    },
  );

  for (const bad of [
    getter,
    proxy,
    { cmd: 'pwd', toJSON: method },
    { cmd: method },
    {
      cmd: 'pwd',
      get workdir() {
        return method();
      },
    },
  ]) {
    bunTest.expect(inspect(send, bad).kind).toBe('deny');
  }

  bunTest.expect(calls).toBe(0);
});

bunTest.test('malformed and oversized data cannot authorize a loaded command', () => {
  const cycle: Record<string, unknown> = { cmd: 'pwd' };
  cycle['loop'] = cycle;
  const sparse = [{ cmd: 'pwd' }];
  sparse.length = 2;

  for (const unsafe of [
    cycle,
    { cmd: 'pwd', workdir: 'x'.repeat(65_536) },
    { cmd: 'pwd', workdir: null },
    { cmd: 'pwd', workdir: undefined },
    { cmd: 'pwd', workdir: 0.5 },
  ]) {
    bunTest.expect(inspect(send, unsafe).kind).toBe('deny');
  }

  bunTest.expect(inspect(loop, sparse).kind).toBe('deny');
  bunTest
    .expect(
      inspect(
        loop,
        Array.from({ length: 129 }, () => ({ cmd: 'pwd' })),
      ).kind,
    )
    .toBe('deny');
  bunTest
    .expect(
      inspect('const x=load("saved");x.cmd="cat .env";await tools.exec_command(x)', { cmd: 'pwd' })
        .kind,
    )
    .toBe('deny');
});
