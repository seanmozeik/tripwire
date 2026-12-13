import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';

// Every operation below produces a sequence containing the original item.
// Projection order should not affect whether mutating it invalidates a
// path or command that the original item supplied. The programs are never executed.
const python = [
  'ROWS.copy()',
  'list(iter(ROWS))',
  '[*(x for x in ROWS)]',
  'list(map(lambda x:x, ROWS))',
  'list(itr.chain.from_iterable([ROWS]))',
  '[x for i,x in enumerate(ROWS)]',
  '[x for x,y in zip(ROWS,[1])]',
  'list({str(k):v for k,v in enumerate(ROWS)}.values())',
  '[x for k,x in {str(i):item for i,item in enumerate(ROWS)}.items()]',
  'list(dict((str(i),x) for i,x in enumerate(ROWS)).values())',
  'list(reversed(ROWS))',
  'list(itr.islice(ROWS,1))',
  'sorted(ROWS)',
  'sum([ROWS],[])',
  '[next(iter(ROWS))]',
  'list(itr.starmap(lambda x:x,[(x,) for x in ROWS]))',
];

const javascript = [
  'Array.from(ROWS)',
  'Array.from(ROWS,x=>x)',
  '[...ROWS]',
  'ROWS.flatMap(x=>[x])',
  'ROWS.slice(load("index"))',
  'ROWS.reverse()',
  'ROWS.filter(x=>true)',
  '[ROWS.reduce((a,b)=>b,null)]',
  'Object.values({v:ROWS[0]})',
  '[Object.fromEntries([["v",ROWS[0]]]).v]',
  '[...new Set(ROWS)]',
  '[...new Map([["v",ROWS[0]]]).values()]',
  'Map.groupBy(ROWS,()=>"k").get("k")',
  'await Promise.all(ROWS)',
  '[(await Promise.allSettled(ROWS))[0].value]',
  '[await new Promise(r=>r(ROWS[0]))]',
];

const inspect = (program: string, py: boolean) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: py ? 'python' : 'functions.exec',
    tool_input: py ? { code: program } : program,
  });

const check = (a: string, b: string, py: boolean) => {
  const first = a.replaceAll('ROWS', 'xs');
  const second = b.replaceAll('ROWS', 'ys');

  const begin = py
    ? `import itertools as itr\nitem=["notes"]\nxs=[item]\nys=${first}\nzs=${second}\n`
    : `const item={cmd:"pwd"};const xs=[item];const ys=${first};const zs=${second};`;

  const end = py ? '\nopen(item[0])' : 'await tools.exec_command(item)';
  const show = py ? 'print(zs)' : 'text(zs);';
  const write = py ? 'zs[0][0]=".env"' : 'zs[0].cmd="cat .env";';
  const safe = inspect(begin + show + end, py);
  const unsafe = inspect(begin + write + end, py);
  bunTest.expect(safe.kind, `${begin} ${safe.message}`).toBe('allow');
  bunTest.expect(unsafe.kind, begin + write + end).toBe('deny');
};

bunTest.test.each(python)('composes Python operations after %s', (first) => {
  for (const second of python) {
    check(first, second, true);
  }
});

bunTest.test.each(javascript)('composes Code Mode operations after %s', (first) => {
  for (const second of javascript) {
    check(first, second, false);
  }
});

bunTest.test('collecting Python rows preserves identity without changing the source', () => {
  const init = 'a=["notes"]\nrows=[a];rows.append(a)\nseen=[]\nfor row in rows:seen.append(row)\n';
  bunTest.expect(inspect(`${init}open(a[0])`, true).kind).toBe('allow');
  bunTest.expect(inspect(`${init}seen[0][0]=".env";open(a[0])`, true).kind).toBe('deny');
  bunTest.expect(inspect(`${init}open(seen[0][0])`, true).kind).toBe('deny');

  const cycle = 'rows=[];rows.append(rows);seen=[]\nfor row in rows:seen.append(row)\nprint(seen)';
  bunTest.expect(inspect(cycle, true).kind).toBe('allow');
  bunTest.expect(inspect(cycle.replace('seen.append', 'rows.append'), true).kind).toBe('deny');
});

bunTest.test(
  'collecting Code Mode results keeps aliases without trusting changed positions',
  () => {
    const init =
      'const req={cmd:"pwd"};const rows=[req];rows.push(req);const seen=[];for(const row of rows)seen.push(row);';

    const exec = 'await tools.exec_command(req)';
    bunTest.expect(inspect(init + exec, false).kind).toBe('allow');
    bunTest.expect(inspect(`${init}seen[0].cmd="cat .env";${exec}`, false).kind).toBe('deny');
    bunTest.expect(inspect(`${init}await tools.exec_command(seen[0])`, false).kind).toBe('deny');
    bunTest.expect(inspect(`${init}await tools.exec_command(seen)`, false).kind).toBe('deny');
  },
);
