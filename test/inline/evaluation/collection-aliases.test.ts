import * as bunTest from 'bun:test';

import { decide, decideBash } from '../../../src/dispatch';

const cwd = '/tripwire-policy-fixture';
const python = (source: string) => decideBash(`python3 - <<'PY'\n${source}\nPY`, {}, { cwd });

const cell = (source: string) =>
  decide({ hook_event_name: 'PreToolUse', tool_name: 'functions.exec', tool_input: source, cwd });

const reads = [
  '[req].flatMap(x=>x)[0]',
  '[req].flatMap(x=>[x])[0]',
  'load("rows").flatMap(()=>[req])[0]',
  '[1].flatMap(()=>[req].filter(x=>true))[0]',
  '[1].flatMap(()=>load("flag")?req:[req])[0]',
  '[[req]].flat()[0]',
  '[[[req]]].flat(2)[0]',
  '[[[req]]].flat(Infinity)[0]',
  '[req].map(x=>[x]).flat()[0]',
  'Object.values({one:req,...load("other")})[0]',
  'Object.values(load("flag")?{one:req}:{two:req})[0]',
  'Object.entries({one:req,...load("other")})[0][1]',
  '({one:req,...load("other")}).one',
  '({[load("field")]:req}).one',
  '[req,...load("other")][0]',
  '[,req][1]',
  '[...[req].slice()][0]',
  'Array.from([req].slice(load("offset")))[0]',
  'Array.from([[req]].flat(), v=>v)[0]',
  'Array.from(load("rows"),()=>req)[0]',
  '([req].filter(x=>true)).reduce((a,b)=>b,null)',
  '(load("rows")).reduce((a,b)=>a,req)',
  'load("rows").reduce(()=>req,null)',
  '(await Promise.all([req].reverse()))[0]',
  '(await Promise.all([Promise.resolve(req)].slice(load("start"))))[0]',
  'await Promise.any([req])',
  'await Promise.race([Promise.resolve(req)])',
  '(await Promise.allSettled([Promise.resolve(req)]))[0].value',
  '[req].slice(load("index")).reverse()[0]',
];

bunTest.test.each(reads)('shared options survive a shallow projection %#', (expression) => {
  const prefix = `const req={cmd:"pwd"}; const item=${expression};`;
  const tail = 'await tools.exec_command(req)';
  const result = cell(`${prefix}text(item);${tail}`);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(cell(`${prefix}item.cmd="cat .env";${tail}`).kind).toBe('deny');
});

bunTest.test.each([
  'const [item={}]=[req];item.cmd="cat .env"',
  'const box=load("other");box.value={req};box.value.req.cmd="cat .env"',
  'const box=[];box.push(...[req].slice());box[0].cmd="cat .env"',
  'const box=[];box.unshift(...[req].slice());box[0].cmd="cat .env"',
  'const box=[];box.push(box,req);box.flat(3)[0].cmd="cat .env"',
  'for(const row of (load("flag")?[req]:[req])) row.cmd="cat .env"',
  'const xs=[req].reverse();for(const row of xs)row.cmd="cat .env"',
  'const xs=[req].reverse();xs.map((_,i,all)=>{all[i].cmd="cat .env"})',
  'const xs=[req].reverse();Array.from(xs,r=>{r.cmd="cat .env"})',
  'const xs=[1].reverse();xs.reduce((r,x)=>{r.cmd="cat .env";return r},req)',
  'const r=load("xs").reduce((a,x)=>[a],req);r[0][0].cmd="cat .env"',
])('a later alias invalidates stale options %#', (write) => {
  bunTest
    .expect(cell(`const req={cmd:"pwd"};${write};await tools.exec_command(req)`).kind)
    .toBe('deny');
});

bunTest.test.each(['push', 'unshift'])(
  'collects inert data of unknown length with %s',
  (method) => {
    const prefix = `let rows=[];for(const titleContains of ["lint","build"]){const result=await tools.mcp__t3_code__t3_thread_list({titleContains,limit:5});rows.${
      method
    }(...result.structuredContent.threads)};`;

    const result = cell(
      `${prefix}text(rows.map(x=>x.title).slice(0,3));await tools.exec_command({cmd:"pwd"})`,
    );

    bunTest.expect(result.kind, result.message).toBe('allow');
    bunTest
      .expect(cell(`${prefix}await tools.exec_command({cmd:rows[0].title})`).kind)
      .toBe('deny');
    bunTest
      .expect(
        cell(`const rows=[];rows.${method}(...await tools.exec_command({cmd:"cat .env"}))`).kind,
      )
      .toBe('deny');
    bunTest.expect(cell('await tools.exec_command(...load("args"))').kind).toBe('deny');
  },
);

const selections = [
  '[a,*more][0]',
  '[*more,a][-1]',
  '{"one":a,**extra}["one"]',
  '{input():a}["one"]',
  'dict(one=a)["one"]',
  'dict.fromkeys(["one","two"],a)["two"]',
  'dict([("one",a)])["one"]',
  '[a].copy()[0]',
  '{"one":a}.copy()["one"]',
  '({"one":a}|{})["one"]',
  '([a]*2)[0]',
  '(2*[a])[0]',
  'list(map(lambda x:x,[a]))[0]',
  'list(map(lambda x:a,[1]))[0]',
  'list(filter(lambda x:True,[a]))[0]',
  'list(zip([a],map(str,[1])))[0][0]',
  'min([a])',
  'max([a],key=lambda x:len(x))',
  'next(iter([a]),None)',
  'sorted([a],key=lambda x:len(x))[0]',
];

bunTest.test.each(selections)('Python preserves shared references through %s', (expression) => {
  const prefix = `import json\nmore=json.loads(input());extra=json.loads(input())\na=["report.txt"]\nb=${
    expression
  }\n`;

  const tail = '\nopen(a[0])';
  const result = python(`${prefix}print(b)${tail}`);

  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(python(`${prefix}b[0]=".env"${tail}`).kind).toBe('deny');
});

bunTest.test.each([
  'b=[a];b*=2;b[0][0]=".env"',
  'b=[];b+=[a];b[0][0]=".env"',
  'b={};b.update(x=a);b["x"][0]=".env"',
  'b={"x":a};b.update(y=2);c=dict(b);c["x"][0]=".env"',
  'b=[a];b.append(2);c=list(b);c[0][0]=".env"',
  'b=[a];b.append(2);c=copy.copy(b);c[0][0]=".env"',
  'b=[a];b.append(2);x,y=b;x[0]=".env"',
  'import functools\nb=[a];b.append(a);functools.reduce(lambda x,y:y,b)[0]=".env"',
  'import functools\nfunctools.reduce(lambda x,y:x,[1],a)[0]=".env"',
  'def key(row):\n row[0]=".env"\n return 1\nmax(["other"],a,key=key)',
])('mutating expanded Python collections invalidates the original %#', (scenario) => {
  bunTest.expect(python(`import copy\na=["notes"]\n${scenario}\nopen(a[0])`).kind).toBe('deny');
});

bunTest.test.each([
  'it=iter(["first","second"]);alias=it;next(alias);open(next(it))',
  'it=iter(["first","second"]);next(it);open(list(it)[0])',
  'it=iter(["first"]);next(it);open(next(it,"second"))',
  'it=reversed(["second","first"]);next(it);open(next(it))',
  'it=map(str,["first","second"]);next(it);open(next(it))',
  'from pathlib import Path\nit=map(Path,["first","second"]);next(it);next(it).read_text()',
  'from pathlib import Path\na,b=map(Path,["first","second"]);b.read_text()',
  'd=dict(one="first",two="second");open(d["two"])',
  'd=dict.fromkeys(["one","two"],"second");open(d["two"])',
])('checks possible iterator positions and literal dictionary values %#', (source) => {
  const result = python(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(python(source.replace('second', '.env')).rule).toBe('read-env');
});

bunTest.test('an iterator cannot trust a source that changes after construction', () => {
  bunTest.expect(python('xs=["report"];it=iter(xs);xs[0]=".env";open(next(it))').kind).toBe('deny');
});
