import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';
import type { CodeLanguage } from '../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const check = (language: CodeLanguage, source: string, prefix = '') =>
  decideBash(
    `${prefix}${language === 'python' ? 'python3' : 'node'} - <<'SOURCE'\n${source}\nSOURCE`,
    {},
    { cwd },
  );

const reads: readonly [CodeLanguage, string][] = [
  ['python', 'from pathlib import Path\nprint((Path.home() / "docs" / "report.txt").read_text())'],
  ['python', 'from pathlib import Path\nprint(Path("~/docs/report.txt").expanduser().read_text())'],
  [
    'python',
    'from pathlib import Path\nprint(Path(".").joinpath("src","report.txt").read_text(errors="ignore"))',
  ],
  [
    'python',
    'from pathlib import Path\nprint(Path("docs/tmp").with_name("report.txt").read_text())',
  ],
  [
    'python',
    'from pathlib import Path\nprint(open(Path("docs/report.txt").absolute().as_posix()).read())',
  ],
  [
    'python',
    'import os\nhead,tail=os.path.split("docs/report.txt"); print(open(os.path.join(head,tail)).read())',
  ],
  [
    'python',
    'import os\nprint(open(os.path.join(os.path.dirname("docs/f"),os.path.basename("src/report.txt"))).read())',
  ],
  ['python', 'import os\nprint(open(os.path.abspath("report.txt")).read())'],
  ['python', 'import os\nprint(open(os.path.relpath("docs/report.txt","docs")).read())'],
  ['python', 'import os\nprint(open(os.path.normpath("./docs/../report.txt")).read())'],
  [
    'javascript',
    'const path=require("node:path"); require("fs").readFileSync(path.resolve("docs","report.txt"))',
  ],
  [
    'javascript',
    'const {basename,join}=require("node:path"); require("fs").readFileSync(join("docs",basename("src/report.txt")))',
  ],
  [
    'javascript',
    'const p=require("path"); const f=p.parse("docs/report.txt"); require("fs").readFileSync(p.join(f.dir,f.base))',
  ],
  [
    'javascript',
    'const p=require("node:path/posix"); require("fs").readFileSync(p.relative("/tmp","/tmp/report.txt"))',
  ],
  [
    'javascript',
    'const p=require("node:path").posix; require("fs").readFileSync(p.join(p.dirname("docs/test.txt"),"report.txt"))',
  ],
  [
    'javascript',
    'const p=require("node:path"); require("fs").readFileSync(p.join(require("os").homedir(),"docs","report.txt"))',
  ],
];

bunTest.test.each(reads)('%s path construction retains policy checks %#', (language, source) => {
  const result = check(language, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
  bunTest.expect(check(language, source.replace('report.txt', '.env')).rule).toBe('read-env');
});

bunTest.test.each([
  [
    'python',
    'from pathlib import Path\nprint(Path("docs/report.md").with_suffix(".txt").read_text())',
    'docs/report.txt',
  ],
  [
    'python',
    'from pathlib import Path\nprint(Path("docs/temp.txt").with_stem("report").read_text())',
    'docs/report.txt',
  ],
  ['python', 'from pathlib import Path\nopen(str(Path())+"/report.txt")', './report.txt'],
  ['python', 'import os\nopen(os.path.join("docs","")+"report.txt")', 'docs/report.txt'],
  [
    'python',
    'from pathlib import Path\nopen(str(Path("docs")/"/tmp"/"report.txt"))',
    '/tmp/report.txt',
  ],
  ['python', 'import os\nopen(os.path.dirname("name")+"report.txt")', 'report.txt'],
  [
    'python',
    'import os\nname,ext=os.path.splitext("dir/.hidden.txt")\nopen(name+ext)',
    'dir/.hidden.txt',
  ],
  [
    'javascript',
    'require("fs").readFileSync(require("path").join("docs","/tmp","report.txt"))',
    'docs/tmp/report.txt',
  ],
  [
    'javascript',
    'require("fs").readFileSync(require("path").resolve("docs","/tmp","report.txt"))',
    '/tmp/report.txt',
  ],
] satisfies [CodeLanguage, string, string][])('%s path semantics %#', (language, source, path) => {
  const report = analyzeCode(language, source, [], cwd);
  bunTest.expect(report.gap).toBeNull();
  bunTest.expect(report.operations[0]).toMatchObject({ kind: 'read', path });
});

bunTest.test.each([
  ['python', 'from pathlib import Path\nopen(Path.home()/"report.txt")'],
  ['python', 'from pathlib import Path\nopen(Path("~/report.txt").expanduser())'],
  [
    'javascript',
    'require("fs").readFileSync(require("path").join(require("os").homedir(),"report.txt"))',
  ],
] satisfies [CodeLanguage, string][])(
  'home resolution requires verified startup %#',
  (language, source) => {
    bunTest.expect(check(language, source, 'HOME=/tmp/other ').kind).toBe('deny');
    bunTest.expect(analyzeCode(language, source, [], cwd, { home: null }).gap).not.toBeNull();

    const accepted = analyzeCode(language, source, [], cwd, {
      home: '/tripwire-policy-fixture/home',
    });

    bunTest.expect(accepted.gap).toBeNull();
    bunTest
      .expect(accepted.operations[0])
      .toMatchObject({ kind: 'read', path: '/tripwire-policy-fixture/home/report.txt' });
  },
);

bunTest.test.each([
  [
    'python',
    'from pathlib import Path\nprint(Path("dir").joinpath(open("dynamic.txt").read()).read_text())',
  ],
  [
    'python',
    'from pathlib import Path\nprint(Path("tmp.txt").with_name("../elsewhere").read_text())',
  ],
  ['python', 'from pathlib import Path\nprint(Path("dir/abc").read_text(errors="custom"))'],
  ['python', 'from pathlib import Path\nprint(Path("~other/report.txt").expanduser().read_text())'],
  ['javascript', 'require("fs").readFileSync(require("path").resolve(process.env.USER))'],
  [
    'javascript',
    'require("fs").readFileSync(require("path").parse(require("fs").readFileSync("input.txt","utf8")).base)',
  ],
] satisfies [CodeLanguage, string][])(
  'unresolved file operations remain blocked %#',
  (language, source) => {
    bunTest.expect(check(language, source).kind).toBe('deny');
  },
);
