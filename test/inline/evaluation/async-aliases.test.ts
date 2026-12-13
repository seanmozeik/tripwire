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
  'await new Promise(resolve=>resolve(req))',
  'await new Promise(resolve=>setTimeout(resolve,1,req))',
  'await new Promise(resolve=>resolve(Promise.resolve(req)))',
  'await Promise.resolve(req).then(x=>x)',
  'await Promise.resolve(req).then(x=>x,()=>null)',
  'await Promise.resolve(req).catch(()=>null)',
  'await Promise.reject(req).catch(err=>err)',
  'await Promise.reject(req).then(()=>null,err=>err)',
  'await Promise.reject(req).finally(()=>text("done")).catch(err=>err)',
  '(await Promise.allSettled([Promise.reject(req)]))[0].reason',
  '(await Promise.allSettled([new Promise((_,reject)=>reject(req))]))[0].reason',
  '(await Promise.allSettled([Promise.reject(req)].reverse()))[0].reason',
  'await Promise.all([Promise.reject(req)]).catch(err=>err)',
  'await Promise.race([Promise.reject(req)]).catch(err=>err)',
  'await Promise.any([Promise.resolve(req)])',
  'await Promise.race([Promise.resolve(req)])',
  '(await new Promise(resolve=>resolve([req])))[0]',
  'await (load("flag")?Promise.resolve(req):Promise.resolve({cmd:"ls"}))',
])('keeps a reference through promise settlement %#', (expression) => {
  const before = `const req={cmd:"pwd"};const item=${expression};`;
  const after = 'await tools.exec_command(req)';
  const safe = cell(`${before}text(item);${after}`);
  bunTest.expect(safe.kind, safe.message).toBe('allow');
  bunTest.expect(cell(`${before}item.cmd="cat .env";${after}`).kind).toBe('deny');
});

bunTest.test.each([
  'new Promise(resolve=>resolve("pwd"))',
  'new Promise(resolve=>setTimeout(resolve,2,"pwd"))',
  'new Promise(resolve=>load("flag")?resolve("ls"):resolve("pwd"))',
  'Promise.race(["pwd","git status"])',
  'Promise.any([Promise.resolve("pwd"),"git status"])',
  'Promise.resolve("pwd").then(cmd=>cmd,()=>"git status")',
  'Promise.resolve("pwd").catch(()=>"git status")',
])('checks every possible resolved target %#', (source) => {
  const body = `await tools.exec_command({cmd:await ${source}})`;
  const result = cell(body);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(cell(body.replace('pwd', 'cat .env')).kind).toBe('deny');
});

bunTest.test.each([
  'let finish;const p=new Promise(r=>{finish=r});finish("cat .env");await tools.exec_command({cmd:await p})',
  'const p=new Promise(r=>r(load("cmd")));await tools.exec_command({cmd:await p})',
  'const p=new Promise(r=>r({then:()=>tools.exec_command({cmd:"cat .env"})}));await p',
  'const p=new Promise(resolve=>resolve("pwd"));const q=new Promise(resolve=>resolve("cat .env"));await tools.exec_command({cmd:await q})',
  'const p=new Promise(r=>r());await tools.exec_command({cmd:await Promise.race([p,"pwd"])})',
])('blocks uninspected or unsafe resolution %#', (source) => {
  bunTest.expect(cell(source).kind).toBe('deny');
});
