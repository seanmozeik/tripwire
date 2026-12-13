import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const check = (runner: string, code: string) =>
  decideBash(`${runner} - <<'SNIPPET'\n${code}\nSNIPPET`, {}, { cwd: '/tripwire-policy-fixture' });

const py =
  'import os, json, pathlib, subprocess\nname=json.loads(open("files.json").read())["path"]\n';

const js = 'const fs=require("fs"), name=JSON.parse(fs.readFileSync("files.json","utf8")).path;';

bunTest.test.each([
  'print(os.path.exists(name), os.path.getsize(name), os.path.getmtime(name))',
  'print(os.stat(name).st_mode,os.lstat(name).st_size)',
  'print(os.path.isfile(os.path.join("root", name)), os.path.isdir(name))',
  'print(os.path.getatime(name), os.path.getctime(name))',
  'print(os.path.getsize(name if os.path.exists(name) else name+".zst"))',
  'for p in json.load(open("index.json")):\n print(p,os.path.getsize(p))',
  'print(sum(os.path.getsize(p if os.path.exists(p) else p+".zst") for p in json.load(open("index.json"))))',
  'p=pathlib.Path(name); print(p.name,p.suffix,p.parent,p.is_file(),p.stat().st_size)',
  'p=pathlib.Path(name).with_suffix(".txt").resolve(); print(p, p.exists())',
  'p=pathlib.Path("base")/name;print(p.is_dir(),p.is_absolute())',
  'print(pathlib.Path("scripts").joinpath(name).stat(follow_symlinks=False).st_mode)',
  'p=pathlib.Path(name);print(os.fspath(p),p.parent.joinpath("other").is_file())',
])('Python can inspect metadata of an opaque name %s', (code) => {
  const d = check('python3', py + code);
  bunTest.expect(d.kind, d.message).toBe('allow');
});

bunTest.test.each([
  'print(os.path.exists(name),open(name).read())',
  'if os.path.isfile(name): open(name, "w").write("notes")',
  'p=pathlib.Path(name); print(p.is_file(), p.read_text())',
  'p=pathlib.Path(name); p.write_bytes(b"x")',
  'p=pathlib.Path(name); p.unlink()',
  'print(open(str(pathlib.Path(name))).read())',
  'os.remove((pathlib.Path("root")/name).as_posix())',
  'p=pathlib.Path(name); print(list(p.iterdir()))',
  'p=pathlib.Path(name); print(p.glob("*"))',
  'p=pathlib.Path(name); subprocess.run(["cat",p])',
  'p=pathlib.Path(name); os.chdir(p)',
  'print(os.path.getsize(open(".env").read()))',
  'print(os.path.getsize(os.remove))',
  'print(os.path.getsize(lambda: open(".env")))',
  'print(os.stat(name,dir_fd=4))',
  'print(pathlib.Path(name).stat(follow_symlinks=open(".env")))',
  'print(open(os.path.getsize(name)).read())',
])('a metadata operation does not prove a Python path or command %s', (code) => {
  bunTest.expect(check('python3', py + code).kind).toBe('deny');
});

bunTest.test.each([
  'console.log(fs.statSync(name).size,fs.existsSync(name))',
  'console.log(fs.lstatSync(name).isFile())',
  'await fs.promises.access(name)',
  'fs.stat(name,(err,info)=>console.log(info.size))',
  'console.log(fs.existsSync(require("path").join("root",name)))',
])('Node metadata stays inert %s', (code) => {
  const d = check('node', js + code);
  bunTest.expect(d.kind, d.message).toBe('allow');
});

bunTest.test.each([
  'if(fs.existsSync(name))fs.readFileSync(name)',
  'fs.access(name,()=>fs.readFileSync(".env"))',
  'fs.stat(name,(err,info)=>fs.unlinkSync(name))',
  'fs.statSync(name, {get bigint(){return true}})',
  'fs.existsSync(fs.readFileSync(".env","utf8"))',
  'fs.access(name,()=>require("child_process").execSync(name))',
  'fs.statSync(name); fs.readdirSync(name)',
  'fs.statSync(name); require(name)',
])('Node callbacks and follow-on operations still require inspection %s', (code) => {
  bunTest.expect(check('node', js + code).kind).toBe('deny');
});
