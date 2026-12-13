import * as bunTest from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';
import type { CodeLanguage } from '../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const check = (language: CodeLanguage, source: string, directory = cwd) =>
  decideBash(
    `${language === 'python' ? 'python3' : 'node'} - <<'SOURCE'\n${source}\nSOURCE`,
    {},
    { cwd: directory },
  );

const pipelines: readonly [CodeLanguage, string][] = [
  [
    'python',
    'import pathlib,json\nfor p in map(pathlib.Path,["one.txt",*[f"src/{x}" for x in ["two.txt","second.txt"]]]): print(json.loads(p.read_text()))',
  ],
  [
    'python',
    'from pathlib import Path\nfor p in sorted([Path("one.txt")])+sorted([Path("second.txt")]):\n with p.open(encoding="utf-8") as f: print(f.read())',
  ],
  ['python', 'for i,p in enumerate(["one.txt","second.txt"],start=1): print(i,open(p).read())'],
  [
    'python',
    'from pathlib import Path\nfor p,v in zip(["one.txt","second.txt"],["a","b"]): Path(p).write_text(v)',
  ],
  [
    'javascript',
    'const fs=require("node:fs/promises"); const files=["one.txt","second.txt"]; const rows=await Promise.all(files.map(async p=>JSON.parse(await fs.readFile(p,"utf8")))); console.log(rows)',
  ],
  [
    'javascript',
    'const fs=require("node:fs"); for (const [i,p] of ["one.txt","second.txt"].entries()) console.log(i,fs.readFileSync(p))',
  ],
  [
    'python',
    `from pathlib import Path
a,b=map(Path,"one.txt second.txt".split())
print(a.read_text(),b.read_text())`,
  ],
  [
    'python',
    `for kind in "one.txt second.txt".split():
 print(open("logs/"+kind).read(110))`,
  ],
  [
    'python',
    `import json
from pathlib import Path
files,changes=json.loads(r'''[{"one.txt":"foo","second.txt":"bar"},{}]''')
for name,body in files.items():
 Path(name).write_text(body)`,
  ],
  [
    'python',
    `from pathlib import Path
def names(paths):
 return [Path("src")/s for s in paths if s]
for f in names(["one.txt","second.txt"]):
 print(f.read_text())`,
  ],
  [
    'python',
    `from pathlib import Path
print((Path.cwd()/"second.txt").read_text())`,
  ],
  [
    'javascript',
    `const fs=require("fs"); const updates={"one.txt":"a","second.txt":"b"}; for(const [k,v] of Object.entries(updates)) fs.writeFileSync(\`src/\${k}\`,v)`,
  ],
  [
    'javascript',
    `const fs=require("fs"); const names=Object.keys({"one.txt":1,"second.txt":2}); names.map(x=>\`src/\${x}\`).forEach(p=>fs.readFileSync(p,"utf8"))`,
  ],
  [
    'javascript',
    `const fs=require("fs"); ["one.txt","second.txt"].filter(n=>n.length).map(n=>\`src/\${n}\`).forEach(p=>fs.readFileSync(p))`,
  ],
  [
    'javascript',
    'const fs=require("fs"); JSON.parse(\'["one.txt","second.txt"]\').forEach(p=>fs.readFileSync(p))',
  ],
  [
    'javascript',
    'const fs=require("fs"); "one.txt second.txt".split(" ").slice(1).forEach(n=>fs.readFileSync(n))',
  ],
  [
    'javascript',
    'const fs=require("fs"); Object.values({x:["one.txt"],y:["second.txt"]}).flatMap(a=>a).forEach(n=>fs.readFileSync(n))',
  ],
];

bunTest.test.each(pipelines)('checks every target in %s: %s', (language, source) => {
  const report = analyzeCode(language, source, [], cwd);
  bunTest.expect(report.gap).toBeNull();
  bunTest
    .expect(report.operations.some((op) => 'path' in op && op.path.endsWith('second.txt')))
    .toBe(true);
  bunTest.expect(check(language, source).kind).toBe('allow');
  const unsafe = source.replaceAll('second.txt', '.env');
  bunTest.expect(analyzeCode(language, unsafe, [], cwd).gap).toBeNull();
  bunTest.expect(check(language, unsafe).kind).toBe('deny');
});

bunTest.test.each([
  "python3 - src/{one,sub/{two,second.txt}} <<'PY'\nimport sys\nfrom pathlib import Path\nfor p in map(Path,sys.argv[1:]): print(p.read_text())\nPY",
  'node - one second.txt <<\'JS\'\nconst fs=require("fs"); process.argv.slice(2).forEach(p=>fs.readFileSync(p))\nJS',
])('preserves argv through %s', (command) => {
  bunTest.expect(decideBash(command, {}, { cwd }).kind).toBe('allow');
  bunTest.expect(decideBash(command.replace('second.txt', '.env'), {}, { cwd }).kind).toBe('deny');
});

const listings: readonly [CodeLanguage, string][] = [
  [
    'python',
    'import os\nfor e in os.scandir("logs"):\n if e.is_file():print(e.name,open(e.path).read())',
  ],
  [
    'python',
    'import os\nwith os.scandir("logs") as entries:\n for e in entries: print(e.stat().st_size,open(e).read())',
  ],
  [
    'python',
    'import os\nprint([open(e.path).read() for e in os.scandir("logs") if not e.is_dir()])',
  ],
  [
    'python',
    'import os\nfor e in os.scandir("logs"): print(open(os.path.join("logs",e.name)).read())',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const e of fs.readdirSync("logs",{withFileTypes:true})){if(e.isFile())console.log(fs.readFileSync("logs/"+e.name,"utf8"))}',
  ],
  [
    'javascript',
    'const fs=require("fs");fs.readdirSync("logs",{withFileTypes:true}).filter(e=>!e.isDirectory()).forEach(e=>fs.readFileSync("logs/"+e.name))',
  ],
  [
    'javascript',
    'const fs=require("fs");fs.readdir("logs",{withFileTypes:true},(err,entries)=>entries.map(e=>fs.readFileSync("logs/"+e.name)))',
  ],
  [
    'javascript',
    'const fs=require("fs").promises;for(const e of await fs.readdir("logs",{withFileTypes:true})){console.log(await fs.readFile("logs/"+e.name,"utf8"))}',
  ],
  [
    'javascript',
    'const fs=require("fs/promises");fs.readdir("logs",{withFileTypes:true}).then(entries=>Promise.all(entries.map(e=>fs.readFile("logs/"+e.name,"utf8"))))',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const f of fs.readdirSync("logs","utf8")){const path="logs/"+f;if(fs.statSync(path).isFile())fs.readFileSync(path)}',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const {name} of fs.readdirSync("logs",{withFileTypes:true}))console.log(fs.readFileSync("logs/"+name))',
  ],
  [
    'javascript',
    'import {readdir,readFile} from "node:fs/promises";for(const e of await readdir("logs",{withFileTypes:true})){console.log(await readFile("logs/"+e.name,"utf8"))}',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const f of fs.readdirSync("logs",{encoding:"utf8",recursive:false})){console.log(fs.readFileSync("logs/"+f))}',
  ],
  [
    'python',
    `import glob,json
for p in sorted(glob.glob("logs/*"+str("23")+".log")):
 try: print(json.load(open(p)))
 except Exception: print(open(p).read(110))`,
  ],
  [
    'python',
    `import glob
for p in glob.iglob("logs/**/*.log",recursive=True):
 print(open(p).read())`,
  ],
  [
    'python',
    `import os
for root,dirs,files in os.walk("logs"):
 for f in files: print(open(os.path.join(root,f)).read())`,
  ],
  [
    'python',
    `import os
from pathlib import Path
for f in os.listdir("logs"): print((Path("logs")/f).read_text())`,
  ],
  [
    'javascript',
    `const fs=require("fs"); fs.readdirSync("logs").map(n=>\`logs/\${n}\`).forEach(p=>fs.readFileSync(p,"utf8"))`,
  ],
];

bunTest.test.each(listings)(
  'inspects directory candidates and aliases in %s: %s',
  (language, source) => {
    const directory = mkdtempSync(path.join(tmpdir(), 'tripwire-list-'));

    try {
      const logs = path.join(directory, 'logs');
      mkdirSync(logs);
      writeFileSync(path.join(logs, 'good23.log'), '{}');
      const report = analyzeCode(language, source, [], directory);
      bunTest.expect(report.gap).toBeNull();
      bunTest
        .expect(report.operations.some((op) => op.kind === 'read' && op.path === 'logs/good23.log'))
        .toBe(true);
      bunTest.expect(check(language, source, directory).kind).toBe('allow');
      writeFileSync(path.join(directory, '.env'), 'fictional');
      symlinkSync('../.env', path.join(logs, 'other23.log'));
      bunTest.expect(check(language, source, directory).kind).toBe('deny');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  },
);

bunTest.test.each([
  [
    'javascript',
    'const fs=require("fs"); for(const e of fs.readdirSync("logs",{withFileTypes:true})){e.name=".env";fs.readFileSync(e.name)}',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const f of fs.readdirSync("logs",{encoding:"base64"}))fs.readFileSync(f)',
  ],
  [
    'javascript',
    'const fs=require("fs");for(const f of fs.readdirSync("logs",{recursive:true}))fs.readFileSync(f)',
  ],
  ['python', 'import json\nfor p in json.loads(open("paths.json").read()): open(p)'],
  ['python', 'import subprocess\nsubprocess.run(sorted(["echo","notes"]))'],
  ['python', 'import json\nd=json.loads(\'{"p":"safe"}\')\nd.update({"p":".env"})\nopen(d["p"])'],
  ['javascript', `const fs=require("fs"); fs.readFileSync(\`src/\${fs.readFileSync("name")}\`)`],
  [
    'javascript',
    'const fs=require("fs"); ["safe",".env"].filter(x=>x).forEach(p=>fs.readFileSync(p))',
  ],
  [
    'javascript',
    'const fs=require("fs"); const a=["safe",".env"].filter(x=>x); fs.readFileSync(a[0])',
  ],
  ['javascript', `const fs=require("fs"); [1].map(v=>\`x\${fs.readFileSync(".env")}\`)`],
  [
    'javascript',
    'const fs=require("fs"); [1].map(v=>require("child_process").execSync("git reset --hard"))',
  ],
] satisfies [CodeLanguage, string][])(
  'keeps unverified operations blocked in %s: %s',
  (language, source) => {
    bunTest.expect(check(language, source).kind).toBe('deny');
  },
);

bunTest.test('does not reuse a snapshot after lazy Python inputs change', () => {
  const source =
    'from pathlib import Path\nxs=["a.txt"]\npaths=map(Path,xs)\nxs[0]=".env"\nfor p in paths: print(p.read_text())';

  bunTest.expect(check('python', source).kind).toBe('deny');
});

bunTest.test('nested callbacks inspect commands as well as paths', () => {
  const source =
    'const {execFileSync}=require("node:child_process"); ["status","diff"].map(x=>[x]).forEach(args=>execFileSync("git",args))';

  bunTest.expect(check('javascript', source).kind).toBe('allow');
  bunTest
    .expect(
      check('javascript', source.replace('"diff"', '"reset"').replace('[x]', '[x,"--hard"]')).kind,
    )
    .toBe('deny');
});

bunTest.test('inline audit of log files preserves glob matches through nested generators', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'tripwire-audit-'));

  try {
    writeFileSync(path.join(directory, 'audit.jsonl'), '{}');

    const source = `import json,glob,collections
rows=[json.loads(line) for p in sorted(glob.glob("audit.jsonl*"),reverse=True) for line in open(p) if "kind" in line]
print(collections.Counter((r["ts"][:10],r["host"]) for r in rows).most_common(20))`;

    bunTest.expect(check('python', source, directory).kind).toBe('allow');
    bunTest
      .expect(
        check('python', 'import os\nfor r,d,f in os.walk("."): d.append("other")', directory).kind,
      )
      .toBe('deny');
    bunTest
      .expect(
        check(
          'python',
          'import glob\npaths=glob.glob("*.jsonl")\nopen("later.jsonl","w")\nfor p in paths: open(p)',
          directory,
        ).kind,
      )
      .toBe('deny');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
