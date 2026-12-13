import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const check = (source: string) =>
  decideBash(`node - <<'CODE'\n${source}\nCODE`, {}, { cwd: '/tripwire-policy-fixture' }).kind;

bunTest.test.each([
  'import p, { cwd as here } from "node:process"; console.log(here(), p.platform)',
  'import { once, exit } from "node:process"; once("SIGTERM",()=>exit(0))',
  'const p = require("process"); console.log(p.version, p.memoryUsage())',
  'const start=process.threadCpuUsage();console.log(start,process.threadCpuUsage(start),process.cpuUsage())',
  'import {threadCpuUsage as usage} from "node:process"; console.log(usage().user)',
  'import {Buffer as Buf} from "node:buffer"; console.log(Buf.from("ok").toString("utf8"))',
  'const b = await import("node:buffer"); console.log(b.Buffer.byteLength("ok"))',
  'const mod = require("node:module"); console.log(mod.builtinModules.includes("fs"), typeof mod.stripTypeScriptTypes)',
  'import {isBuiltin, stripTypeScriptTypes} from "node:module"; console.log(isBuiltin("node:path"), stripTypeScriptTypes("type T = number"))',
  'import { createRequire } from "node:module"; const r = createRequire(import.meta.url); console.log(r.resolve("example"))',
  'import {createRequire} from "module"; console.log(createRequire("/tmp/example.cjs")("fs").readFileSync("note.txt"))',
  'import {pathToFileURL, URL} from "node:url"; console.log(pathToFileURL("note.md"), new URL("file:///tmp/note").pathname)',
  'import {readFileSync} from "node:fs"; import {fileURLToPath} from "node:url"; console.log(readFileSync(fileURLToPath("file:///tmp/note.txt")))',
  'import assert from "node:assert/strict"; assert.equal(1,1); assert.deepEqual({x: 1}, {x: 1})',
  'import {stringify} from "node:querystring"; console.log(stringify({a: 1}))',
  'const name = process.platform === "test" ? "fs" : "node:fs"; console.log(require(name).readFileSync("note.txt"))',
  'import {getBuiltinModule} from "node:process"; getBuiltinModule("fs").readFileSync("note")',
])('recognizes the checked Node capability in %s', (source) => {
  bunTest.expect(check(source)).toBe('allow');
});

bunTest.test.each([
  'import {env} from "node:process"; console.log(env)',
  'import {env} from "process"; console.log(env.PRIVATE_TOKEN)',
  'import p from "node:process"; p.once("exit",()=>require("fs").readFileSync(".env"))',
  'const p = require("process"); p.kill(1234)',
  'process.threadCpuUsage(require("fs").readFileSync(".env"))',
  'require("child_process").execSync(String(process.threadCpuUsage().user))',
  'require("node:module").register("./code.mjs")',
  'import {createRequire} from "node:module"; createRequire(import.meta.url)("./code.js")',
  'import {createRequire} from "module"; createRequire("/tmp/path.cjs")("fs").readFileSync(".env")',
  'require("node:module").createRequire("/tmp/file.mjs")("example/package.json")',
  'require("node:module").createRequire("/tmp/file.mjs")("child_process").execSync("git reset --hard")',
  'const {Buffer}=require("node:buffer"); const buf=Buffer.from("file");require("fs").readFileSync(buf)',
  'require("node:module").stripTypeScriptTypes(require("fs").readFileSync(".env"))',
  'const {fileURLToPath}=require("url"); require("fs").readFileSync(fileURLToPath("file:///tmp/%2eenv"))',
  'const {fileURLToPath}=require("url"); require("fs").readFileSync(fileURLToPath(process.argv[3]))',
  'require("assert").throws(()=>require("fs").unlinkSync("important"))',
  'process.getBuiltinModule("fs").readFileSync(".env")',
  'process.getBuiltinModule("vm").runInThisContext("foo")',
  'const m = process.platform === "test" ? "fs" : "unknown-module"; require(m)',
  'const m = process.platform === "test" ? "node:fs" : "fs"; require(m).readFileSync(".env")',
])('denies unverified Node effects in %s', (source) => {
  bunTest.expect(check(source)).toBe('deny');
});
