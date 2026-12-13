import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    cwd: '/tripwire-policy-fixture',
    tool_name: 'functions.exec',
    tool_input: { code },
  });

bunTest.test.each([
  [
    'const a=["pwd","git status","pwd"];for(let i=0;i<a.length-1;i++)text(await tools.exec_command({cmd:a[i+1]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=0;i!==a.length;i++)text(await tools.exec_command({cmd:a[i]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=0;i<a.length;i=i+1)text(await tools.exec_command({cmd:a[i]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=0;i<a.length;i++){const f=()=>{return a[i]};text(await tools.exec_command({cmd:f()}))}',
    'allow',
  ],
  [
    'const a=["pwd","git status","pwd"];for(let i=0;i<=(a.length-2);i++)text(await tools.exec_command({cmd:a[i+1]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=0;i!=a.length;i++)text(await tools.exec_command({cmd:a[i]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=a.length-1;i>=0;i=i-1)text(await tools.exec_command({cmd:a[i]}))',
    'allow',
  ],
  [
    'const a=["pwd","git status"];for(let i=0;i<a.length+0;i++)text(await tools.exec_command({cmd:a[i]}))',
    'allow',
  ],
  [
    'const a=["pwd","git reset --hard","pwd"];for(let i=0;i<a.length-1;i++)text(await tools.exec_command({cmd:a[i+1]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i!==a.length;i++)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<a.length;i=i+1)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<a.length;i++){const f=()=>{return a[i]};text(await tools.exec_command({cmd:f()}))}',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard","pwd"];for(let i=0;i<=(a.length-2);i++)text(await tools.exec_command({cmd:a[i+1]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i!=a.length;i++)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=a.length-1;i>=0;i=i-1)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<a.length+0;i++)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<=i;i++)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<i+1;i++)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i!==3;i+=2)text(await tools.exec_command({cmd:a[i]}))',
    'deny',
  ],
  [
    'let n=2;const a=["pwd","git reset --hard"];for(let i=0;i<n-1;i++){text(await tools.exec_command({cmd:a[i]}));n=3}',
    'deny',
  ],
  [
    'const a=["pwd","git reset --hard"];for(let i=0;i<1;i=i+1){i=1;text(await tools.exec_command({cmd:a[i]}))}',
    'deny',
  ],
  [
    'const paths=["a","b"];for(let i=0;i<paths.length;i++){text(await tools.exec_command({cmd:"cat "+paths[i]}))}',
    'allow',
  ],
  [
    'const paths=["a","b"]; for(let i=paths.length-1;i>=0;--i) text(await tools.exec_command({cmd:"cat "+paths[i]}))',
    'allow',
  ],
  ['for(let i=2;i<=6;i+=2)text(await tools.exec_command({cmd:"cat file-"+String(i)}))', 'allow'],
  ['for(let i=6;i>0;i-=2)text(await tools.exec_command({cmd:"cat file-"+String(i)}))', 'allow'],
  ['const n=3;for(let i=0;i<n;++i){text(await tools.exec_command({cmd:"cat file-"+i}))}', 'allow'],
  ['let i="pwd";for(let i=0;i<2;i++)text(i);text(await tools.exec_command({cmd:i}))', 'allow'],
  [
    'for(let i=0;i<2;i++)for(let j=0;j<2;j++)text(await tools.exec_command({cmd:"cat "+i+"/"+j}))',
    'allow',
  ],
  [
    'const cmds=["pwd","git status"];for(let i=0;i<cmds.length;i++){const cmd=cmds[i];text(await tools.exec_command({cmd}))}',
    'allow',
  ],
  [
    'const xs=["pwd","git status"];let pick=()=>"pwd";for(let i=0;i<xs.length;i++){pick=()=>xs[i]}text(await tools.exec_command({cmd:pick()}))',
    'allow',
  ],
  [
    'const cmds=["pwd","git reset --hard"];for(let i=0;i<cmds.length;i++)text(await tools.exec_command({cmd:cmds[i]}))',
    'deny',
  ],
  [
    'const cmds=["git reset --hard","pwd"];for(let i=cmds.length-1;i>=0;i--)text(await tools.exec_command({cmd:cmds[i]}))',
    'deny',
  ],
  [
    'for(let i=0;i<=6;i+=2)text(await tools.exec_command({cmd:i===6?"git reset --hard":"pwd"}))',
    'deny',
  ],
  [
    'const cmds=["pwd","git reset --hard"];for(let i=0;i<1;i++){i=1;text(await tools.exec_command({cmd:cmds[i]}))}',
    'deny',
  ],
  [
    'const cmds=["pwd"];for(let i=0;i<cmds.length;i++){text(await tools.exec_command({cmd:cmds[i]}));cmds.push("git reset --hard")}',
    'deny',
  ],
  [
    'let i="git reset --hard";for(let i=0;i<2;i++)text(i);text(await tools.exec_command({cmd:i}))',
    'deny',
  ],
  [
    'let n=1;for(let i=0;i<n;i++){text(await tools.exec_command({cmd:i===2?"git reset --hard":"pwd"}));n=3}',
    'deny',
  ],
  ['for(let i=0;i<2;i=await tools.exec_command({cmd:"git reset --hard"})){text(i)}', 'deny'],
  [
    'const cmds=["pwd","git reset --hard"];let pick=()=>"pwd";for(let i=0;i<cmds.length;i++){pick=()=>cmds[i]}text(await tools.exec_command({cmd:pick()}))',
    'deny',
  ],
  [
    'const cmds=["pwd","git reset --hard"];for(let i=0;i<2;i++){if(load("stop"))break;text(await tools.exec_command({cmd:cmds[i]}))}',
    'deny',
  ],
] satisfies [string, 'allow' | 'deny'][])('Code Mode lexical counter %#', (code, expected) => {
  const result = inspect(code);

  bunTest.expect(result.kind, result.message).toBe(expected);
});
