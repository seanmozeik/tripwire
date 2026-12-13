import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import type { CodeLanguage } from '../../src/lib/code/types';

const check = (language: CodeLanguage, source: string) =>
  decideBash(
    `${language === 'python' ? 'python3' : 'node'} - <<'SOURCE'\n${source}\nSOURCE`,
    {},
    { cwd: '/tripwire-policy-fixture' },
  );

const reads: readonly [CodeLanguage, string][] = [
  ['python', 'import json\nfor obj in map(json.loads,open("report.txt")): print(obj.get("name"))'],
  ['python', 'import json\nprint(json.loads(next(open("report.txt"))))'],
  [
    'python',
    'with open("report.txt") as src, open("output.txt","w") as output: output.writelines(src.readlines())',
  ],
  ['python', String.raw`with open("report.txt") as f: print(*f.read().splitlines(),sep="\n")`],
  [
    'python',
    'import re\ns=open("report.txt").read()\nprint(re.subn(r"hello",lambda m:m.group(0).upper(),s,flags=re.S))',
  ],
  [
    'python',
    'import json\nfrom collections import Counter\nc=Counter()\nfor row in map(json.loads,open("report.txt")): c[row["k"]]+=1\nprint(c.most_common(10))',
  ],
  [
    'javascript',
    'const fs=require("fs"); const rows=JSON.parse(fs.readFileSync("report.txt","utf8")); const c={}; for(const r of rows){ c[r.k]??=0; c[r.k]++ }; console.log(c)',
  ],
  [
    'javascript',
    'const fs=require("fs"); const runs=JSON.parse(fs.readFileSync("report.txt","utf8")); console.log(runs.findIndex(r=>r.id===1)); console.log(...runs)',
  ],
  [
    'python',
    'from pathlib import Path\nwith Path("report.txt").open(encoding="utf8") as f:print(*(line.strip() for line in f))',
  ],
  [
    'python',
    'import json\nwith open("report.txt") as f: rows = [json.loads(l) for l in f if l.strip()]\nprint(f"{rows=}")',
  ],
  ['python', 'with open("report.txt"): pass'],
  [
    'python',
    'from collections import defaultdict\nc=defaultdict(int)\nfor s in open("report.txt"):c[s[0]]+=1\nprint(c)',
  ],
];

bunTest.test.each(reads)(
  '%s stream or aggregation retains policy checks %#',
  (language, source) => {
    const result = check(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
    bunTest.expect(check(language, source.replace('report.txt', '.env')).rule).toBe('read-env');
  },
);

bunTest.test.each([
  'import json,sys\nprint(json.loads(sys.stdin.readline()))',
  'import sys\nprint(*[l.strip() for l in sys.stdin.readlines()],sep=",")',
  'import sys,json\nfor row in map(json.loads,sys.stdin): print(row["k"])',
  'import io\nwith io.StringIO("text") as f: print(f.read())',
])('known streams can provide ordinary data %#', (source) => {
  const result = check('python', source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  ['python', 'import re\nre.subn("x",lambda m:open(".env").read(),"x")'],
  ['python', 'import json\nfor line in map(json.loads,open("/dev/zero")): print(line)'],
  ['python', 'for line in map(lambda q: open(q).read(),open("rows")):print(line)'],
  ['python', 'import json\nwith open("one") as src, open(".env","w") as out: json.dump([],out)'],
  ['python', 'import sys\nopen(sys.stdin.readline())'],
  ['python', 'import subprocess\nsubprocess.run(["printf",*open("args").read().split()])'],
  ['python', 'a=["notes"]; alias=a; alias+=[".env"]; open(a[-1])'],
  ['python', 'a=["notes"]; b={"nested":a}; b["nested"]+=[".env"]; open(a[-1])'],
  ['python', 'a=[1]; a[0:len(open(".env").read())]=[2]'],
  ['python', 'with open("notes") as a, open(".env") as b: pass'],
  ['javascript', 'const c={}; c[require("fs").readFileSync(".env","utf8")]++'],
  ['javascript', 'const c={}; c.k+=require("fs").readFileSync(".env","utf8")'],
  ['javascript', 'const c={}; c.k??=require("fs").readFileSync(".env","utf8")'],
  ['javascript', 'const arr=[".env"]; arr.findIndex(p=>require("fs").readFileSync(p))'],
  ['javascript', 'const c={}; c.__proto__=JSON.parse("{}")'],
  ['javascript', 'const f=require("fs"); console.log(...[f.readFileSync(".env")])'],
  [
    'javascript',
    'const f=require("fs"); f.readFileSync(...JSON.parse(f.readFileSync("data.txt","utf8")))',
  ],
] satisfies [CodeLanguage, string][])(
  'aggregation cannot hide an effect or supply unknown operands %#',
  (language, source) => {
    bunTest.expect(check(language, source).kind).toBe('deny');
  },
);
