import * as bunTest from 'bun:test';

import { decide } from '../../../../src/dispatch';

const check = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec',
    tool_input: code,
    cwd: '/tripwire-policy-fixture',
  });

bunTest.test.each([
  'const outputs=Object.entries(table).map(([key,fn])=>[key,fn()]);text(outputs)',
  'Object.values(table).forEach(fn=>fn())',
  'await Promise.all(Object.values(table).map(fn=>fn()))',
  'Object.entries(table).flatMap(([k,f])=>[k,f()])',
])('invokes every selected function in a literal table %#', (expression) => {
  const safe = `const table={status:()=>tools.exec_command({cmd:"git status"}), other:()=>tools.exec_command({cmd:"git diff"})};${
    expression
  }`;

  const result = check(safe);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(safe.replace('git diff', 'cat .env')).kind).toBe('deny');
  bunTest.expect(check(safe.replace('git status', 'git reset --hard')).kind).toBe('deny');
});

bunTest.test.each([
  'const a=[()=>"pwd"];text(a)',
  'const table={f:()=>"pwd"};text(Object.entries(table))',
  'const table={f:()=>"pwd"};Object.values(table).map(console.log)',
  'const rows=[()=>"pwd"];rows.push(()=>"cat .env");rows.forEach(f=>tools.exec_command({cmd:f()}))',
  'const table={get f(){return ()=>"pwd"}};Object.values(table).map(f=>f())',
  'const table={f:()=>"pwd"};Object.values(table).map(f=>f)',
  'const table={f:()=>"pwd"};Object.values(table).map(load("callback"))',
])('no execution through uninspected tables or callbacks %#', (code) => {
  bunTest.expect(check(code).kind).toBe('deny');
});

const stored = (body: string, cmd = 'git status') =>
  check(
    `let external="pwd";const outer=[];store("f",${JSON.stringify(
      body,
    )});text(await eval(load("f"))(${JSON.stringify(cmd)}))`,
  );

bunTest.test.each([
  'cmd=>[cmd].map(s=>{let text="";text+=s;return tools.exec_command({cmd:s})})',
  'cmd=>[cmd].map(s=>{let rows=[];rows.push(s);return tools.exec_command({cmd:s})})',
  'cmd=>[cmd].map(s=>{let x=0; x++; return [s].map(t=>{let x=0;x++;return tools.exec_command({cmd:t})})})',
  'cmd=>[cmd].map(function(s){let count=0;count+=1;return tools.exec_command({cmd:s})})',
])('nested helpers own their local counters and arrays %#', (body) => {
  const result = stored(body);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(stored(body, 'cat .env').kind).toBe('deny');
});

bunTest.test.each([
  'cmd=>[cmd].map(s=>{external=s;return 1})',
  'cmd=>[cmd].map(s=>{outer.push(s);return 1})',
  'cmd=>{const rows=[]; [cmd].forEach(s=>rows.push(s));return rows}',
  'cmd=>{let action=cmd;const r=Promise.resolve().then(()=>tools.exec_command({cmd:action}));action="cat .env";return r}',
  'cmd=>[cmd].map(s=>{let action=s;const r=Promise.resolve().then(()=>tools.exec_command({cmd:action}));action="cat .env";return r})',
  'cmd=>[cmd].map(s=>{let rows=outer;rows.push(s);return rows})',
  'cmd=>[cmd].map(s=>{let rows=[]; rows=outer;rows.push(s);return rows})',
  'cmd=>[cmd].map(s=>{const x={cmd:s};x.cmd="cat .env";return tools.exec_command(x)})',
])('caller state and stale nested captures stay blocked %#', (body) => {
  bunTest.expect(stored(body).kind).toBe('deny');
});

bunTest.test('numeric reporting after dynamic grouping cannot determine a command', () => {
  const setup =
    'const g={};for(const row of load("rows")){g[row.key]={total:row.n,values:[]}}const report=Object.values(g).map(v=>v.total.toFixed(2));';

  const result = check(`${setup}text(report)`);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(`${setup}await tools.exec_command({cmd:report[0]})`).kind).toBe('deny');
});
