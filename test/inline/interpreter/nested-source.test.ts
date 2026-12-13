import * as bunTest from 'bun:test';

import { decide } from '../../../src/dispatch';
import type { CodeLanguage } from '../../../src/lib/code/types';

const cwd = '/tripwire-policy-fixture';

const inspect = (language: CodeLanguage, code: string) =>
  decide({ hook_event_name: 'PreToolUse', cwd, tool_name: language, tool_input: { code } });

bunTest.test.each([
  ['python', 'print(eval("1"))'],
  ['python', 'exec("1")'],
  ['python', 'exec("import os");print(os.name)'],
  ['python', 'p="notes.txt";print(eval("open(p).read()"))'],
  ['python', 'exec("p=\'notes.txt\'");print(open(p).read())'],
  ['python', String.raw`exec("def read(p):\n return open(p).read()"); print(read("notes"))`],
  ['python', 'from pathlib import Path\ns=\'print(Path("notes").read_text())\';exec(s)'],
  ['python', 'import subprocess\nexec(\'subprocess.run(["git","status"])\')'],
  ['python', "s='print(1)';exec('exec(s)')"],
  ['javascript', 'const fs=require("fs"); console.log(eval(\'fs.readFileSync("ok","utf8")\'))'],
  ['javascript', 'const p="notes";eval(\'console.log(require("fs").readFileSync(p))\')'],
  ['typescript', 'const s: string="1+2";console.log(eval(s))'],
] satisfies [CodeLanguage, string][])('allow %s literal inner source %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('allow');
});

bunTest.test.each([
  ['python', 'print(eval("open(\'.env\').read()"))'],
  ['python', 'exec("p=\'.env\'");print(open(p).read())'],
  ['python', 'exec("import os; os.remove(\'example.txt\')")'],
  ['python', String.raw`exec("def read(p):\n return open(p).read()"); print(read(".env"))`],
  ['python', 'exec(open("script.py").read())'],
  ['python', 'exec("print(1)",{})'],
  ['python', 'import subprocess\nexec(\'subprocess.run(["git","reset","--hard"])\')'],
  ['python', "source='exec(source)';exec(source)"],
  ['python', 'e=eval;e("1")'],
  ['python', 'def fn():\\n return eval("1")\nfn()'],
  ['python', 'print(eval("1; 2"))'],
  ['python', 'exec("if :")'],
  ['javascript', 'const fs=require("fs");eval(\'fs.readFileSync(".env")\')'],
  ['javascript', 'eval(require("fs").readFileSync("script","utf8"))'],
  ['javascript', 'eval(\'console.log(1);require("fs").readFileSync(".env")\')'],
  ['javascript', 'const e=eval;e("1")'],
  ['javascript', 'let p="x";eval(\'p=".env"\');require("fs").readFileSync(p)'],
  ['javascript', 'const s="eval(s)";eval(s)'],
  ['typescript', "eval('process.env')"],
  ['javascript', 'eval(\'require("child_process").execSync("git reset --hard")\')'],
] satisfies [CodeLanguage, string][])('deny %s literal inner source %#', (language, source) => {
  const result = inspect(language, source);
  bunTest.expect(result.kind, result.message).toBe('deny');
});

bunTest.test('an unresolved call points to its original location without echoing data', () => {
  const result = inspect(
    'python',
    'value = "fictional private content"\nprint(undetermined(value))',
  );

  bunTest.expect(result.kind).toBe('deny');
  bunTest.expect(result.message).toContain('line 2, column 7');
  bunTest.expect(result.message).not.toContain('fictional private content');
});
