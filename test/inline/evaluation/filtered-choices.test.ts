import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  [
    'python',
    "from collections import Counter\nimport json\nrows=list(map(json.loads,open('log.jsonl')))\nprint(Counter((r['cwd'],str(r['dirWords'])) for r in rows).most_common(12))\nprint(Counter(r['pattern'] for r in rows).most_common(15))",
  ],
  ['python', 'import json;print(list(map(json.loads,open("events.jsonl"))))'],
  ['python', 'import json;print(list(map(json.loads,open("events.jsonl").read().splitlines())))'],
  ['python', 'import json; print(list(map(lambda line:json.loads(line),open("log.jsonl"))))'],
  ['python', 'import json; print([json.loads(line) for line in open("log.jsonl")])'],
  [
    'python',
    'for x in [s for s in ["abc.txt",".env"] if s.endswith(".txt")]:print(open(x).read())',
  ],
  [
    'javascript',
    'const fs=require("fs");["a",".env"].filter(s=>s!==".env").forEach(p=>fs.readFileSync(p))',
  ],
  [
    'javascript',
    'const fs=require("fs");[".env","ok"].filter(s=>!s.startsWith(".")).forEach(p=>fs.readFileSync(p))',
  ],
  [
    'python',
    'import sys,subprocess\nflag="status" if sys.argv else "diff";subprocess.run(["git",flag])',
  ],
  [
    'python',
    'import sys,subprocess\ncmd="git status" if sys.argv else "git diff";subprocess.run(cmd,shell=True)',
  ],
  [
    'python',
    'import sys,json\nwith open("one" if sys.argv else "two") as f: print(list(map(json.loads,f)))',
  ],
  [
    'javascript',
    'const cmd=process.argv.length?"pwd":"git diff";require("child_process").execSync(cmd)',
  ],
  [
    'javascript',
    'const sub=process.argv.length?"status":"diff";require("child_process").spawnSync("git",[sub,"--stat"])',
  ],
  ['typescript', 'const action=process.argv.length?"status":"diff";Bun.spawnSync(["git",action])'],
  [
    'javascript',
    'const a=["a",".env","b"].filter(p=>!p.includes("env")); a.forEach(p=>require("fs").readFileSync(p))',
  ],
  [
    'python',
    'allowed = [p for p in ["readme",".env"] if not p.startswith(".")];print([open(p).read() for p in allowed])',
  ],
  [
    'javascript',
    'const cmd=process.argv.length?"git":"pwd";require("child_process").execFileSync(cmd,[])',
  ],
] satisfies [CodeLanguage, string][])(
  'allow %s filters, streams, and process alternatives %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  [
    'javascript',
    'const fs=require("fs");[".env","ok"].filter(async s=>!s.startsWith(".")).forEach(p=>fs.readFileSync(p))',
  ],
  ['python', 'print([open(p).read() for p in ["a",".env"] if p!=".env"])'],
  [
    'python',
    "from collections import Counter\nimport json\nrows=list(map(json.loads,open('.env')))\nprint(Counter((r['cwd'],str(r['dirWords'])) for r in rows).most_common(12))\nprint(Counter(r['pattern'] for r in rows).most_common(15))",
  ],
  [
    'python',
    'import sys,subprocess\nflag="status" if sys.argv else "reset";subprocess.run(["git",flag,"--hard"])',
  ],
  [
    'python',
    'import sys,subprocess\ncmd="git status" if sys.argv else "git reset --hard";subprocess.run(cmd,shell=True)',
  ],
  [
    'python',
    'import sys,json\nwith open("one" if sys.argv else ".env") as f: print(list(map(json.loads,f)))',
  ],
  [
    'javascript',
    'const cmd=process.argv.length?"pwd":"git reset --hard";require("child_process").execSync(cmd)',
  ],
  [
    'javascript',
    'const sub=process.argv.length?"status":"reset";require("child_process").spawnSync("git",[sub,"--hard"])',
  ],
  [
    'typescript',
    'const action=process.argv.length?"status":"reset";Bun.spawnSync(["git",action,"--hard"])',
  ],
  [
    'javascript',
    'const a=["a",".env","b"].filter(p=>process.argv.length||!p.includes("env")); a.forEach(p=>require("fs").readFileSync(p))',
  ],
  [
    'python',
    'import sys\nallowed = [p for p in ["readme",".env"] if sys.argv or not p.startswith(".")];print([open(p).read() for p in allowed])',
  ],
  [
    'javascript',
    'const cmd=process.argv.length?"git":"printenv";require("child_process").execFileSync(cmd,[])',
  ],
  [
    'javascript',
    'const a=process.argv.length?"a":"b"; require("child_process").spawnSync("echo",[a,a,a,a,a])',
  ],
] satisfies [CodeLanguage, string][])(
  'deny %s filters, streams, and process alternatives %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  },
);
