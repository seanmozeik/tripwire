import * as bunTest from 'bun:test';

import { decide } from '../../src/dispatch';

const inspect = (code: string) =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'python',
    cwd: '/tripwire-policy-fixture',
    tool_input: { code },
  });

bunTest.test.each([
  'import posixpath\nprint(open(posixpath.join("src","note")).read())',
  'from posixpath import normpath,join as j\nprint(open(normpath(j("src","../note"))).read())',
  'import posixpath as p\nprint(p.splitext(p.basename("hello.txt")))',
  'import gzip,json\nwith gzip.open("example.json.gz","rt",encoding="utf-8") as f: print(json.load(f))',
  'from bz2 import open as compressed\nprint(compressed("input.bz2").read().decode("utf-8"))',
  'import lzma\nwith lzma.open("report.xz","wt") as f: f.write("report")',
  'import gzip\nprint(gzip.decompress(open("data.gz","rb").read()).decode())',
  'import ast\nprint(ast.literal_eval(open("values").read()))',
  'import ast\ntree=ast.parse(open("module.py").read(),filename="module.py")\nfor n in ast.walk(tree):\n if isinstance(n,(ast.FunctionDef,ast.ClassDef)):print(n.name,n.lineno)',
  'import ast\nprint(ast.dump(ast.parse("import os"),indent=2))',
  'import copy,json\np=copy.deepcopy(json.load(open("notes.json")))\nprint(json.dumps(p))',
  'import copy\npaths=copy.copy(["a","b"])\nfor p in paths: print(open(p).read())',
  'import stat,os\nprint(stat.S_ISREG(os.stat("test").st_mode),stat.filemode(os.stat("test").st_mode))',
  'import io,contextlib\nb=io.StringIO()\nwith contextlib.redirect_stdout(b): print("hello")\nprint(b.getvalue())',
  'from contextlib import suppress\nwith suppress(FileNotFoundError): print(open("note").read())',
])('models a bounded standard-library operation %#', (code) => {
  const result = inspect(code);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  'import posixpath\nprint(open(posixpath.join("src","../.env")).read())',
  'from posixpath import join\nprint(open(join("src","/.env")).read())',
  'import gzip\nprint(gzip.open(".env.gz","rt").read())',
  'import lzma\nlzma.open(".env","wt").write("bad")',
  'import gzip\ngzip.open(open("dynamic").read(),"rb")',
  'import gzip\ngzip.open("notes","rt",encoding="unsafe-codec")',
  'import gzip\ngzip.open("notes",opener=lambda *a:None)',
  'import ast\nast.parse(open(".env").read())',
  'import ast\neval(ast.literal_eval(open("data").read()))',
  'import ast\nprint(open(ast.literal_eval(open("data").read())).read())',
  'import copy,os\ncopy.deepcopy(os.remove)',
  'import copy\nxs=[["safe"]];ys=copy.copy(xs);ys[0][0]=".env";print(open(xs[0][0]).read())',
  'import copy\nprint(open(copy.deepcopy([".env"])[0]).read())',
  'import contextlib,os\nwith contextlib.suppress(Exception): os.remove("/")',
  'import contextlib,os\nos.chdir("/tmp")\nwith contextlib.suppress(Exception):\n os.chdir("/")\n os.chdir("/tmp")\nos.remove("note")',
  'import contextlib\nwith contextlib.suppress(open("which").read()): print("no")',
  'import contextlib\nwith contextlib.redirect_stdout(open(".env","w")): print("no")',
  'import contextlib\nwith contextlib.chdir("/"): print("no")',
  'import pickle\npickle.loads(b"data")',
  'from urllib.request import urlopen',
  'import runpy\nrunpy.run_path("x.py")',
])('uninspected standard-library behavior or unsafe target stays blocked %#', (code) => {
  bunTest.expect(inspect(code).kind).toBe('deny');
});
