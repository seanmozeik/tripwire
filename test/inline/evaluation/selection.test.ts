import * as bunTest from 'bun:test';

import { decide, decideBash } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';

const cwd = '/tripwire-policy-fixture';

const run = (language: string, source: string) =>
  language === 'cell'
    ? decide({
        hook_event_name: 'PreToolUse',
        tool_name: 'functions.exec',
        tool_input: source,
        cwd,
      })
    : decideBash(`${language} - <<'SOURCE'\n${source}\nSOURCE`, {}, { cwd });

bunTest.test.each([
  [
    'node',
    'const cp=require("child_process");const v=process.argv[9]?["status"]:["diff","--stat"];cp.execFileSync("git",v)',
    '["diff","--stat"]',
    '["reset","--hard"]',
  ],
  [
    'bun',
    'const v=Bun.argv[4]?["pwd"]:["git","status"];Bun.spawnSync(v)',
    '["git","status"]',
    '["cat",".env"]',
  ],
  [
    'python3',
    'import subprocess as s\na=["git","diff"] if input() else ["pwd"]\ns.run(a)',
    '["pwd"]',
    '["cat",".env"]',
  ],
  [
    'python3',
    'import subprocess as s\nif input():\n v=("pwd",)\nelse:\n v=["git","diff"]\ns.run(args=v)',
    '["git","diff"]',
    '["git","reset","--hard"]',
  ],
  [
    'node',
    'const a=["notes"], b=["readme"];const choice=process.argv[9]?a:b;require("fs").readFileSync(choice[0])',
    '"notes"',
    '".env"',
  ],
  ['python3', 'opts={"key":"a"} if input() else {"key":"b"}\nopen(opts["key"])', '"b"', '".env"'],
  [
    'cell',
    'const v=load("flag")?{cmd:"rm example.txt",workdir:"/tmp"}:{cmd:"pwd",workdir:"/"};await tools.exec_command(v)',
    'cmd:"pwd"',
    'cmd:"rm example.txt"',
  ],
  [
    'cell',
    'const v=load("flag")?{cmd:"pwd"}:{cmd:"git diff",max_output_tokens:22};await tools.exec_command({...v})',
    '"git diff"',
    '"cat .env"',
  ],
  [
    'cell',
    'const v=load("flag")?{cmd:"pwd"}:{cmd:"git diff"};await tools.exec_command({cmd:v.cmd})',
    '"git diff"',
    '"cat .env"',
  ],
  [
    'cell',
    'const v=load("flag")?{cmd:"pwd"}:{cmd:"git diff"};await tools.exec_command({cmd:v["cmd"]})',
    '"git diff"',
    '"cat .env"',
  ],
])('bounded selection keeps whole records and vectors %#', (lang, source, safe, unsafe) => {
  const result = run(lang, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(run(lang, source.replace(safe, unsafe)).kind).toBe('deny');
});

bunTest.test.each([
  [
    'node',
    'const a=["a"],b=["b"];const v=process.argv[9]?a:b;v[0]=".env";require("fs").readFileSync(a[0])',
  ],
  [
    'node',
    'const a=["a"],b=["b"];const v=[a,b][process.argv[9]];v[0]=".env";require("fs").readFileSync(a[0])',
  ],
  ['node', 'const a=["a"],b=["b"];const v=a||b;v[0]=".env";require("fs").readFileSync(a[0])'],
  [
    'node',
    'const a=["a"],b=["b"];let v=b;if(process.argv[9])v=a;v[0]=".env";require("fs").readFileSync(a[0])',
  ],
  [
    'node',
    'const a=["a"],b=["b"];const v=process.argv[9]?{p:a}:{p:b};v.p[0]=".env";require("fs").readFileSync(a[0])',
  ],
  ['python3', 'a=["file"]\nb=["name"]\nx=a if input() else b\nx[0]=".env"\nopen(a[0])'],
  ['python3', 'a=["file"]\nb=["name"]\nx=a if input() else b\nb[0]=".env"\nopen(x[0])'],
  ['python3', 'a=["file",".env"]\nb=["name"]\nx=a if input() else b\nx.pop(0)\nopen(a[0])'],
  ['python3', 'a=["file",".env"]\nb=["name"]\nx=a if input() else b\ndel x[0]\nopen(a[0])'],
  ['python3', 'a=["file",".env"]\nb=["name"]\nx=a if input() else b\nx.sort()\nopen(a[0])'],
  [
    'python3',
    'a={"p":"file"}\nb={"p":"name"}\nx=a if input() else b\nx.update({"p":".env"})\nopen(a["p"])',
  ],
  [
    'cell',
    'const a={cmd:"pwd"},b={cmd:"git diff"};const v=load("flag")?a:b;v.cmd="cat .env";await tools.exec_command(a)',
  ],
  [
    'cell',
    'const a={cmd:"pwd"},b={cmd:"git diff"};const v=load("flag")?a:b;a.cmd="cat .env";await tools.exec_command(v)',
  ],
  [
    'cell',
    'const a=["pwd"],b=["ls"];const v=load("flag")?a:b;v[0]="cat .env";await tools.exec_command({cmd:b[0]})',
  ],
  [
    'cell',
    'const a={cmd:"pwd"};const v=load("flag")?a:load("missing");await tools.exec_command(v)',
  ],
  [
    'cell',
    'const a={cmd:"pwd"};const v=load("flag")?a:load("missing");await tools.exec_command({cmd:v.cmd})',
  ],
  [
    'cell',
    'const a={cmd:"pwd"};const v=load("flag")?a:load("missing");v.cmd="cat .env";await tools.exec_command(a)',
  ],
])('rejects stale aliases and incomplete alternatives %#', (language, source) => {
  bunTest.expect(run(language, source).kind).toBe('deny');
});

bunTest.test('an indirect choice describes one launch without mixing directories', () => {
  const source =
    'const opts=load("flag")?{cmd:"rm report",workdir:"/tmp"}:{cmd:"pwd",workdir:"/"};await tools.exec_command(opts)';

  const result = analyzeCode('typescript', source, [], cwd, { codeMode: true });
  bunTest.expect(result.gap).toBeNull();
  bunTest
    .expect(
      result.operations.map((op) => (op.kind === 'shell' ? [op.group, op.cwd, op.command] : null)),
    )
    .toEqual([
      [0, '/tmp', 'rm report'],
      [0, '/', 'pwd'],
    ]);
});

bunTest.test.each([
  '[a,b].at(0)',
  '[b,a].pop()',
  '[a,b].shift()',
  '[a,b].find(v=>true)',
  '[a,b].findLast(v=>v===a)',
  '[a,b].filter(v=>true)[0]',
  '[a,b].sort()[0]',
  '[a,b].reverse()[1]',
  '[a,b].slice(process.argv[9])[0]',
  '[a,b].splice(0,1)[0]',
  'Object.assign({},{value:a}).value',
])('returned nested references cannot retain a stale file path %#', (expression) => {
  const code = `const a=["file"],b=["note"];const selected=${expression};selected[0]=".env";require("fs").readFileSync(a[0])`;
  bunTest.expect(run('node', code).kind).toBe('deny');
});

bunTest.test.each([
  '[a,b].pop(0)',
  '{"x":a}.setdefault("x",b)',
  '{"x":a}.get(input(),b)',
  '[a,b][::1][0]',
  '[a,b][int(input()):][0]',
])('Python selections preserve item identity %#', (expression) => {
  const code = `a=["file"]\nb=["note"]\nselected=${expression}\nselected[0]=".env"\nopen(a[0])`;
  bunTest.expect(run('python3', code).kind).toBe('deny');
});

bunTest.test.each([
  'const q=[];q.push(a);q[0][0]=".env"',
  'const q={};q.x=a;q.x[0]=".env"',
  'const q=[a];q.push(2);q[0][0]=".env"',
  'const q=[a];q.push(2);q.forEach(item=>{item[0]=".env"})',
])('an opaque container can hold old and newly inserted references %#', (operation) => {
  const code = `const a=["file"];${operation};require("fs").readFileSync(a[0])`;
  bunTest.expect(run('node', code).kind).toBe('deny');
});

bunTest.test.each([
  [
    'cell',
    'const a={cmd:"pwd"},b={cmd:"ls"};const v=load("flag")?a:b;Promise.resolve(1).then(()=>tools.exec_command(v));a.cmd="cat .env"',
  ],
  [
    'node',
    'const a={p:"x"},b={p:"y"};const v=process.argv[9]?a:b;Promise.resolve(1).then(()=>require("fs").readFileSync(v.p));a.p=".env"',
  ],
  [
    'cell',
    'const a={cmd:"pwd"},b={cmd:"ls"};const v=load("flag")?a:b;const f=async()=>{await Promise.resolve(1);await tools.exec_command(v)};f();a.cmd="cat .env"',
  ],
])('a callback may observe a later change to a selected option %#', (lang, source) => {
  const safe = source.slice(0, source.lastIndexOf(';'));
  const result = run(lang, safe);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(run(lang, source).kind).toBe('deny');
});
