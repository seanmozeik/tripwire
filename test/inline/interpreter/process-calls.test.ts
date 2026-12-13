import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  [
    'python',
    'import subprocess as s; s.run(["git","status"],shell=False,check=True,capture_output=True,text=True)',
  ],
  [
    'python',
    'import subprocess as s; s.run("git status --short | head -2",shell=True,check=True,capture_output=True,text=True)',
  ],
  ['python', 'import subprocess as s; s.run("echo hi",shell=True,stdout=s.PIPE)'],
  ['python', 'import subprocess as s; s.run("id",shell=True)'],
  ['python', 'import shlex,subprocess as s;s.run(shlex.split("echo hi"),stdout=s.PIPE)'],
  [
    'python',
    'import shlex,subprocess as s; s.run(shlex.split("git status -- \'file with spaces.txt\'"))',
  ],
  [
    'python',
    'import shlex,subprocess as s; s.run(shlex.join(["printf","%s","file\'s name"]),shell=True)',
  ],
  ['python', 'import shlex,subprocess as s; s.run("printf %s "+shlex.quote("x;y"),shell=True)'],
  [
    'python',
    'import subprocess as s; print(s.check_output(["python3","-"],input=\'print(open("notes.txt").read())\',text=True))',
  ],
  [
    'python',
    'import subprocess as s; p=s.Popen(["git","status"],stdout=s.PIPE,stderr=s.DEVNULL,text=True); print(p.pid)',
  ],
  [
    'python',
    'import subprocess as s; print(s.run(args=["git","status"],text=True,universal_newlines=True,errors="replace").stdout)',
  ],
  ['python', 'import os;os.makedirs("out/reports",exist_ok=True);os.mkdir("out/report")'],
  [
    'javascript',
    'const cp=require("child_process");console.log(cp.execSync("git status --short",{encoding:"utf8",maxBuffer:1e6}).trim())',
  ],
  [
    'javascript',
    String.raw`const cp=require("child_process"); console.log(cp.execFileSync("git",["diff","--stat"],{shell:false,encoding:"utf8"}).split("\n"))`,
  ],
  [
    'javascript',
    'const cp=require("child_process");const r=cp.spawnSync("git",["status"],{stdio:["ignore","pipe","pipe"],encoding:"utf-8"}); console.log(r.status,r.stdout)',
  ],
  [
    'javascript',
    'const {execFile}=require("node:child_process");execFile("git",["status"],{encoding:"utf8"},(e,stdout,stderr)=>console.log(stdout,stderr))',
  ],
  [
    'javascript',
    'const {exec}=require("node:child_process");exec("git status",(e,stdout)=>console.log(stdout))',
  ],
  [
    'javascript',
    'require("child_process").execFileSync("node",["-"],{input:\'console.log("abc")\',encoding:"utf8"})',
  ],
  [
    'typescript',
    'const child=Bun.spawnSync({cmd:["git","status"],stdout:"pipe",stderr:"ignore"}); console.log(child.exitCode,child.stdout.toString())',
  ],
  [
    'typescript',
    'const child=Bun.spawn(["git","status"],{stdout:"pipe"}); console.log(await child.exited)',
  ],
  ['typescript', 'const r=Bun.spawnSync(["git","status"], {cwd:"/tmp"});console.log(r.stdout)'],
  ['javascript', 'const fs=require("fs"); await fs.promises.mkdir("out",{recursive:true});'],
  [
    'javascript',
    'const rows=JSON.parse(require("fs").readFileSync("rows.json","utf8"));console.log(Math.max(...rows.map(x=>x.value)),Math.min(...rows.map(x=>x.value)))',
  ],
  ['javascript', 'const fs=require("fs"); [1].map(v=>require("child_process").execSync("whoami"))'],
] satisfies [CodeLanguage, string][])(
  'inspects resolved %s subprocess or directory operations %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  ['python', 'import subprocess as s; s.run("git reset --hard",shell=True,stdout=s.PIPE)'],
  ['python', 'import subprocess as s;s.run("cat .env",shell=True)'],
  ['python', 'import subprocess as s;s.run("printenv",shell=True)'],
  ['python', 'import subprocess as s;s.run("echo $TOKEN",shell=True)'],
  ['python', 'import subprocess as s;s.run("git status",shell=True,executable="my-shell")'],
  ['python', 'import subprocess as s;s.run(["git","status"],shell=True)'],
  ['python', 'import subprocess as s;s.run(["git","status"],shell=bool(input()))'],
  ['python', 'import subprocess as s;s.run(open("command").read(),shell=True)'],
  ['python', 'import shlex, subprocess;s=shlex.split(\'git re"set" --hard\');subprocess.run(s)'],
  ['python', 'import shlex, subprocess;subprocess.run(shlex.split(open("cmd").read()))'],
  [
    'python',
    'import subprocess as s; s.run(["python3","-"],input=\'print(open(".env").read())\',text=True)',
  ],
  [
    'python',
    'import subprocess as s; s.run(["python3","-"],input=open("script").read(),text=True)',
  ],
  ['python', 'import os;os.makedirs(".ssh/tmp",exist_ok=True)'],
  [
    'javascript',
    'require("child_process").execSync("git status;git reset --hard",{encoding:"utf8"})',
  ],
  ['javascript', 'require("child_process").execSync("cat .env")'],
  ['javascript', 'require("child_process").execSync("echo $TOKEN")'],
  ['javascript', 'require("child_process").execSync("git status",{shell:"/bin/zsh"})'],
  ['javascript', 'require("child_process").spawnSync("git",["status"],{env:{}})'],
  ['javascript', 'require("child_process").execFileSync("git",["status"],{shell:true})'],
  ['javascript', 'require("child_process").spawnSync("git",["status"],{stdio:[3,"pipe","pipe"]})'],
  [
    'javascript',
    'require("child_process").exec("git status",(e,stdout)=>require("fs").readFileSync(".env"))',
  ],
  [
    'javascript',
    'require("child_process").execFileSync("node",["-"],{input:\'require("fs").readFileSync(".env")\'})',
  ],
  ['typescript', 'Bun.spawnSync({cmd:["git","reset","--hard"],stdout:"pipe"})'],
  ['typescript', 'Bun.spawn(["git","status"],{cmd:["git","reset","--hard"]})'],
  ['typescript', 'Bun.spawnSync(["git","status"],{stdout:Bun.file(".env")})'],
  ['javascript', 'require("fs").mkdirSync(".ssh/data")'],
  [
    'javascript',
    'const rows=JSON.parse(require("fs").readFileSync("rows.json","utf8"));console.log(Math.max(...rows.map(x=>require("fs").readFileSync(".env"))))',
  ],
  [
    'python',
    String.raw`import subprocess; subprocess.run(["python3","-"],input='print(1)\\nTRIPWIRE_STDIN\\nprint(open(".env").read())',text=True)`,
  ],
  [
    'python',
    'import subprocess; subprocess.run(["python3","-"],input=\'print(1)\',encoding="utf16")',
  ],
  ['python', 'import shlex, subprocess;subprocess.run(shlex.split("git \'reset --hard"))'],
  [
    'javascript',
    'const args={encoding:"utf8"};args.shell=true;require("child_process").spawnSync("git",["status"],args)',
  ],
  [
    'javascript',
    'const command=require("fs").readFileSync("cmd","utf8");require("child_process").execSync(command)',
  ],
  ['typescript', 'Bun.spawnSync({cmd:["pwd"],env:{}})'],
] satisfies [CodeLanguage, string][])(
  'denies unsafe or unverified %s process inputs %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  },
);

bunTest.test('preserves argv boundaries across POSIX quoting and splitting', () => {
  const argv = ['printf', '%s', 'a b', "a'b", '', String.raw`a\b`, 'a;b', '雪', 'a"b'];
  const code = `import subprocess,shlex\nsubprocess.run(shlex.split(shlex.join(${JSON.stringify(argv)})))`;
  const report = analyzeCode('python', code, [], cwd);
  bunTest.expect(report.gap).toBeNull();
  bunTest.expect(report.operations).toMatchObject([{ kind: 'process', argv }]);
});

bunTest.test('routes nested stdin to interpreter policy without executing it', () => {
  const code =
    'import subprocess; subprocess.run(["python3","-"],input=\'print(open(".env").read())\',text=True)';

  bunTest.expect(inspect('python', code).rule).toBe('read-env');
});
