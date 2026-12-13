import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';

const cell = (source: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'functions.exec',
    tool_input: source,
  });

bunTest.test.each([
  'const m=new Map([["check","git status"],["list","pwd"]]);await tools.exec_command({cmd:m.get("check")})',
  'const routes=new Map([[1,"pwd"],[2,"git status"]]);for(const [k,cmd] of routes)text(await tools.exec_command({cmd}))',
  'const routes=new Map([[1,"pwd"],[2,"git status"]]);for(const cmd of routes.values())await tools.exec_command({cmd})',
  'const m=new Map([["pwd",1],["git status",2]]);for(const cmd of m.keys())await tools.exec_command({cmd})',
  'const m=new Map([["a","pwd"],["b","git status"]]);m.forEach((cmd,key)=>tools.exec_command({cmd}))',
  'const entries=[["cmd","git status"]];const opts=Object.fromEntries(entries);await tools.exec_command(opts)',
  'const entries=[["cmd","git status"]];const opts=Object.fromEntries(new Map(entries));await tools.exec_command(opts)',
  'const entries=[["cmd","git status"]];const opts=Object.fromEntries(Object.entries(Object.fromEntries(entries)));await tools.exec_command(opts)',
  'const cmds=new Set(["pwd","git status","pwd"]);for(const cmd of cmds)await tools.exec_command({cmd})',
  'const cmds=new Set(["pwd","git status","pwd"]);await Promise.all(Array.from(cmds,cmd=>tools.exec_command({cmd})))',
  'const cmds=new Set(["pwd","git status"]);[...cmds].forEach(cmd=>tools.exec_command({cmd}))',
  'const s=new Set(["pwd","git status"]);s.forEach((_,cmd)=>tools.exec_command({cmd}))',
  'const m=Map.groupBy(["pwd","git status"],cmd=>"all");for(const cmd of m.get("all"))await tools.exec_command({cmd})',
  'const m=new Map([["check","pwd"],["check","git status"]]);await tools.exec_command({cmd:m.get("check")})',
  'const tasks=Array.of("pwd","git status");for(const cmd of tasks)await tools.exec_command({cmd})',
  'const tasks=Array("pwd","git status");for(const cmd of tasks)await tools.exec_command({cmd})',
])('inspects commands through bounded collection operations %#', (source) => {
  const result = cell(source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(cell(source.replace('git status', 'cat .env')).kind).toBe('deny');
});

bunTest.test.each([
  'new Map([["k",req]]).get("k")',
  'new Map([["k",req]]).get(load("k"))',
  'new Map().set("k",req).get("k")',
  '[...new Map([["k",req]])][0][1]',
  '[...new Map([["k",req]]).values()][0]',
  '[...new Map([[req,1]]).keys()][0]',
  '[...new Set([req])][0]',
  'Array.from(new Set([req]))[0]',
  '[...new Set().add(req).values()][0]',
  '[...new Set([req]).entries()][0][1]',
  'Array(req)[0]',
  'Array.of(req)[0]',
  'Object.fromEntries([["a",req]]).a',
  'Object.fromEntries([[load("key"),req]]).a',
  'Object.fromEntries(new Map([["a",req]])).a',
  'Map.groupBy([req],()=>"yes").get("yes")[0]',
  'Map.groupBy([req],()=>load("key")).get("yes")[0]',
])('preserves nested references through a collection %#', (expression) => {
  const before = `const req={cmd:"pwd"};const item=${expression};`;
  const next = 'await tools.exec_command(req)';
  const result = cell(`${before}text(item);${next}`);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(cell(`${before}item.cmd="cat .env";${next}`).kind).toBe('deny');
});

bunTest.test.each([
  'const m=new Map([["x","pwd"]]);m.set("x","cat .env");await tools.exec_command({cmd:m.get("x")})',
  'const m=new Map([["x","pwd"]]);const rows=m.values();m.set("x","cat .env");for(const cmd of rows)await tools.exec_command({cmd})',
  'const m=new Map([["x","pwd"]]);for(const cmd of m.values())m.set("y","cat .env")',
  'const m=new Set(["pwd"]);m.forEach((cmd,_,s)=>s.add("cat .env"))',
  'const m=new Map([["x","pwd"]]);await tools.exec_command({cmd:m.get(load("key"))})',
  'const opts=Object.fromEntries([["cmd","pwd"],[load("key"),"cat .env"]]);await tools.exec_command(opts)',
  'const opts=Object.fromEntries([["cmd","pwd"],["__proto__",{}]]);await tools.exec_command(opts)',
  'const opts=Object.fromEntries(Object.entries(process.env));text(opts)',
  'const req={cmd:"pwd"};const m=new Map([["a",req]]);m.forEach(item=>{item.cmd="cat .env"});await tools.exec_command(req)',
  'const req={cmd:"pwd"};const m=new Set([req]);m.forEach(item=>{item.cmd="cat .env"});await tools.exec_command(req)',
])('denies unverified or mutated collection effects %#', (source) => {
  bunTest.expect(cell(source).kind).toBe('deny');
});
