import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const check = (language: CodeLanguage, source: string) =>
  decideBash(
    `${language === 'python' ? 'python3' : 'node'} - <<'SOURCE'\n${source}\nSOURCE`,
    {},
    { cwd },
  );

const reads: readonly [CodeLanguage, string][] = [
  ['javascript', 'const fs=require("fs"); fs.readFileSync("report.txt".replace("r","$&"))'],
  [
    'python',
    'd={"name":"old"}; e={**d,"name":"report.txt"}; print(open(e.get("name", "fallback")).read())',
  ],
  ['python', 'print(open(["wrong","report.txt"][-1]).read())'],
  ['python', 'print(open("  report.txt ".strip().replace("none","no")).read())'],
  ['python', 'print(open("0report.txt!"[1:-1]).read())'],
  ['python', 'from pathlib import Path\np=Path("report.txt"); print(open(f"{p!s}").read())'],
  [
    'javascript',
    'const fs = require("fs"); const base={path:"wrong"}; const config={...base,path:"report.txt"}; fs.readFileSync(config?.["path"])',
  ],
  ['javascript', 'require("fs").readFileSync(["wrong","report.txt"].at(-1))'],
  ['javascript', 'require("fs").readFileSync("xreport.txt!".slice(1,-1))'],
  ['javascript', 'require("fs").readFileSync("FILE".replace("FILE","report.txt"))'],
  ['python', 'print(open("prefix-report.txt".removeprefix("prefix-")).read())'],
  ['python', 'print(open("report.txt.tmp".removesuffix(".tmp")).read())'],
  ['python', 'print(open("TARGET".replace("TARGET","report.txt",1)).read())'],
];

bunTest.test.each(reads)(
  'static %s transformation preserves the real read target %#',
  (language, source) => {
    const result = check(language, source);
    bunTest.expect(result.kind, result.message).toBe('allow');
    bunTest
      .expect(analyzeCode(language, source, [], cwd).operations[0])
      .toMatchObject({ kind: 'read', path: 'report.txt' });
    bunTest.expect(check(language, source.replace('report.txt', '.env')).rule).toBe('read-env');
  },
);

bunTest.test.each([
  ['javascript', 'require("fs").readFileSync(" REPORT.TXT ".trim().toLowerCase())', 'report.txt'],
  ['javascript', 'require("fs").readFileSync(["src","file-"+7].join("/"))', 'src/file-7'],
  ['javascript', 'require("fs").readFileSync("sample".substring(4,1))', 'amp'],
  ['python', 'open(".".join(["report","txt"]))', 'report.txt'],
  ['python', 'open("😀report.txt"[1:])', 'report.txt'],
  ['python', 'open("log-"+str(1_024)+".json")', 'log-1024.json'],
] satisfies [CodeLanguage, string, string][])(
  'exact string operation %#',
  (language, source, path) => {
    const report = analyzeCode(language, source, [], cwd);
    bunTest.expect(report.gap).toBeNull();
    bunTest.expect(report.operations).toMatchObject([{ kind: 'read', path }]);
  },
);

bunTest.test('nested argv and integer conversions reach the process policy', () => {
  const source =
    'import subprocess\nfor rid in [123,456]: print(subprocess.check_output(["printf",str(rid)]))';

  const report = analyzeCode('python', source, [], cwd);
  bunTest.expect(report.gap).toBeNull();
  bunTest.expect(report.operations.map((o) => (o.kind === 'process' ? o.argv : []))).toEqual([
    ['printf', '123'],
    ['printf', '456'],
  ]);
  bunTest
    .expect(
      check('python', source.replace('"printf",str(rid)', '"git","reset","--hard",str(rid)')).rule,
    )
    .toBe('git-reset-hard');
});

bunTest.test.each([
  ['javascript', 'const a=["safe",,".env"]; require("fs").readFileSync(a.at(2))'],
  [
    'javascript',
    'const a=["safe"]; const b=a; b.unshift(".env"); require("fs").readFileSync(a.at(0))',
  ],
  [
    'javascript',
    'const a={path:"safe"}; const b=a; b.path=".env"; require("fs").readFileSync(({...a}).path)',
  ],
  [
    'javascript',
    'const fs=require("fs"); fs.readFileSync(fs.readFileSync("name","utf8").replace("x","$&"))',
  ],
  ['python', 'open(str(1.0))'],
  ['python', 'd={"name":"safe"}; e=d; e.update({"name":".env"});open(d.get("name"))'],
  ['python', 'a=["safe",".env"]; a.remove("safe");open(a[0])'],
  ['python', 'open("".join([open("data").read()]))'],
  ['python', 'open("s".replace("s",open("name").read()))'],
  ['python', 'd=["safe",".env"]; i=int(open("index").read()); open(d[i])'],
] satisfies [CodeLanguage, string][])(
  'unknown or mutated access cannot become a trusted operand %#',
  (language, source) => {
    bunTest.expect(check(language, source).kind).toBe('deny');
  },
);
