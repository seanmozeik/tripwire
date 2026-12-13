import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', 'import sys\np="one" if len(sys.argv)>1 else "other";print(open(p).read())'],
  ['python', 'import sys\nif len(sys.argv)>1:p="one"\nelse:p="other"\nprint(open(p).read())'],
  [
    'python',
    'import sys,json\nwith open("one" if len(sys.argv)>1 else "other") as f:print(json.load(f))',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np=Path("one") if len(sys.argv)>1 else Path("other"); print(p.read_text())',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np="one" if len(sys.argv)>1 else "other";print((Path(".")/p).read_text())',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np="one" if len(sys.argv)>1 else "other";print(Path(p).read_text())',
  ],
  [
    'python',
    'import sys\nf=(lambda:open("one").read()) if len(sys.argv)>1 else (lambda:open("other").read());print(f())',
  ],
  [
    'python',
    'import json\nA=lambda name:name.startswith("A")\nB=lambda name:name.endswith("B")\nfor row in json.load(open("items.json")):\n m=A if row["a"] else B\n print([j for j in row["jobs"] if m(j["name"])])',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=process.argv.length>1?"one":"other"; console.log(fs.readFileSync(p,"utf8"))',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="one";if(process.argv.length>1)p="other";console.log(fs.readFileSync(p,"utf8"))',
  ],
  [
    'javascript',
    'const fs=require("fs"); const get=(k)=>k?"one":"other";console.log(fs.readFileSync(get(process.argv.length)))',
  ],
  [
    'javascript',
    'const fs=require("fs");const match=process.argv.length?x=>fs.readFileSync("one"):x=>fs.readFileSync("other"); ["a"].map(match)',
  ],
  [
    'javascript',
    'const fs=require("fs");const source=JSON.parse(fs.readFileSync("x"));for(const k in source)console.log(source[k])',
  ],
  [
    'javascript',
    'const fs=require("fs");const source={one:1,other:2};for(const k in source)console.log(fs.readFileSync(k))',
  ],
  [
    'javascript',
    'const fs=require("fs");const names=JSON.parse(fs.readFileSync("x"));const A=n=>n.includes("a"),B=n=>n.endsWith("b");for(const row of names){const m=row.tag?A:B;console.log(row.jobs.filter(j=>m(j.name)))}',
  ],
  ['python', 'from collections import Counter\nc=Counter();c["a"]+=1;print([i for i in c])'],
  [
    'javascript',
    'const fs=require("fs");const p=process.argv.length>1?"on":"oth";console.log(fs.readFileSync(p+"e"))',
  ],
  ['python', 'import sys\np="one" if len(sys.argv)>1 else "other";print(open(f"{p}").read())'],
  [
    'javascript',
    `const fs=require("fs");const p=process.argv.length>1?"one":"other";console.log(fs.readFileSync(\`\${p}\`))`,
  ],
] satisfies [CodeLanguage, string][])(
  'allow %s file and callback alternatives %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
  },
);

bunTest.test.each([
  ['python', 'import sys\np="one" if len(sys.argv)>1 else ".env";print(open(p).read())'],
  ['python', 'import sys\nif len(sys.argv)>1:p="one"\nelse:p=".env"\nprint(open(p).read())'],
  [
    'python',
    'import sys,json\nwith open("one" if len(sys.argv)>1 else ".env") as f:print(json.load(f))',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np=Path("one") if len(sys.argv)>1 else Path(".env"); print(p.read_text())',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np="one" if len(sys.argv)>1 else ".env";print((Path(".")/p).read_text())',
  ],
  [
    'python',
    'import sys\nfrom pathlib import Path\np="one" if len(sys.argv)>1 else ".env";print(Path(p).read_text())',
  ],
  [
    'python',
    'import sys\nf=(lambda:open("one").read()) if len(sys.argv)>1 else (lambda:open(".env").read());print(f())',
  ],
  [
    'javascript',
    'const fs=require("fs");const p=process.argv.length>1?"one":".env"; console.log(fs.readFileSync(p,"utf8"))',
  ],
  [
    'javascript',
    'const fs=require("fs");let p="one";if(process.argv.length>1)p=".env";console.log(fs.readFileSync(p,"utf8"))',
  ],
  [
    'javascript',
    'const fs=require("fs"); const get=(k)=>k?"one":".env";console.log(fs.readFileSync(get(process.argv.length)))',
  ],
  [
    'javascript',
    'const fs=require("fs");const match=process.argv.length?x=>fs.readFileSync("one"):x=>fs.readFileSync(".env"); ["a"].map(match)',
  ],
  [
    'javascript',
    'const fs=require("fs");const source={one:1,".env":2};for(const k in source)console.log(fs.readFileSync(k))',
  ],
  ['python', 'import sys\np="one" if len(sys.argv)>1 else ".env";print(open(f"{p}").read())'],
  [
    'javascript',
    `const fs=require("fs");const p=process.argv.length>1?"one":".env";console.log(fs.readFileSync(\`\${p}\`))`,
  ],
  [
    'javascript',
    'const fs=require("fs");const p=process.argv.length>1?"on":".en";fs.readFileSync(p+"v")',
  ],
  [
    'python',
    'import sys\np="good" if len(sys.argv)>1 else open("unknown").read();print(open(f"{p}").read())',
  ],
  [
    'javascript',
    `const fs=require("fs");const p=process.argv.length>1?"good":fs.readFileSync("unknown","utf8");fs.readFileSync(\`\${p}\`)`,
  ],
  [
    'javascript',
    `const fs=require("fs");const p=process.argv.length>1?"good":".en";const suffix=process.argv.length===3?"d":"v";fs.readFileSync(\`\${p}\${suffix}\`)`,
  ],
] satisfies [CodeLanguage, string][])(
  'deny %s file and callback alternatives %#',
  (language, source) => {
    const result = inspect(language, source);
    bunTest.expect(result.kind, result.message).toBe('deny');
  },
);

bunTest.test.each([
  ['git diff --stat', 'allow'],
  ['git reset --hard', 'deny'],
  ['cat .env', 'deny'],
] satisfies [string, 'allow' | 'deny'][])(
  'Code Mode checks both command templates %#',
  (other, kind) => {
    const code = `const v = (await tools.exec_command({cmd:'pwd'})).output; const cmd=v?'git status':${JSON.stringify(other)}; text(await tools.exec_command({cmd}))`;

    const decision = decide({
      hook_event_name: 'PreToolUse',
      cwd,
      tool_name: 'functions.exec',
      tool_input: code,
    });

    bunTest.expect(decision.kind, decision.message).toBe(kind);
  },
);
