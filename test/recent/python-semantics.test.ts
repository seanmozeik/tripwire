import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeCode } from '../../src/lib/code/analyze';

const inspect = (source: string) => analyzeCode('python', source, [], '/tripwire-policy-fixture');

bunTest.describe('recent Python syntax and flow regressions', () => {
  bunTest.test.each([
    String.raw`code="a"; print(rf"\n {code}: \{{\n")`,
    String.raw`code="a"; print(fr"\n {code}: \{{\n")`,
    String.raw`print(rf"\{{literal}}")`,
    String.raw`print(rf"\{1}")`,
    String.raw`print(f"\\{{literal}}")`,
    'print(f"{1:{2}}")',
    String.raw`print(rf"a {f"{1}"} \{{")`,
    'print("a" in {"a", "b"})',
    'ok = miss = 0; print(ok, miss)',
    'd={}; d["a"] = d["b"] = "x"; print(d)',
    'for name in ["a", "b"]:\n open(f"/tmp/{name}.json").read()',
    'for name in ("a", "b"):\n open(f"/tmp/{name}.json").read()',
    'for name in {"a": 1, "b": 2}:\n open(f"/tmp/{name}.json").read()',
    'files={"a.py":[1], "b.py":[2]}\nfor name, lines in files.items():\n print(open("/tmp/"+name).read())',
    'files={"a.py":[1]}\nfor name in files.keys():\n print(open("/tmp/"+name).read())',
    'files={"a":"/tmp/a"}\nfor name in list(files.values()):\n print(open(name).read())',
    'import json\nfor line in ["{}"]:\n try:\n  o=json.loads(line)\n except:\n  continue\n print(o.get("x"))',
    'import json\ndef read(line):\n try:\n  o=json.loads(line)\n except:\n  return None\n print(o.get("x"))\nread("{}")',
    'import json\ntry:\n o=json.loads("{}")\nexcept:\n raise ValueError("bad")\nprint(o.get("x"))',
  ])('inspects supported source: %s', (source) => {
    bunTest.expect(inspect(source).gap).toBeNull();
  });

  bunTest.test('rejects formatted-string normalization beyond its depth budget', () => {
    const source = `print(f"{1:${'{1:'.repeat(82)}x${'}'.repeat(83)}")`;
    bunTest.expect(inspect(source).gap).toContain('inspection depth');
  });

  bunTest.test('records each literal loop path', () => {
    const report = inspect('for name in ["a", "b"]:\n open(f"/tmp/{name}.json").read()');
    bunTest.expect(report.gap).toBeNull();
    bunTest
      .expect([
        ...new Set(
          report.operations
            .filter((operation) => operation.kind === 'read')
            .map((operation) => ('path' in operation ? operation.path : null)),
        ),
      ])
      .toEqual(['/tmp/a.json', '/tmp/b.json']);
  });

  bunTest.test('evaluates a chained assignment RHS once', () => {
    const report = inspect('import os; a = b = os.unlink("/tmp/once"); print(a, b)');
    bunTest.expect(report.gap).toBeNull();
    bunTest
      .expect(report.operations.filter((operation) => operation.kind === 'delete'))
      .toHaveLength(1);
  });

  bunTest.test.each([
    String.raw`print(rf"\{__import__('os').system('id')}")`,
    String.raw`print(f"\{__import__('os').system('id')}")`,
    String.raw`print(rf"{1:{__import__('os').system('id')}}")`,
    String.raw`print(rf"\}")`,
    String.raw`print(rf"\{")`,
    String.raw`print(rf"\{{ {__import__('os').system('id')} ")`,
    'import os\nf=print\nfor x in {1,2}:\n f("id")\n f=os.system',
    'import os\nf=print\ntry:\n f=os.system\nexcept:\n f("id")',
    'target="safe"\ndef f():\n global target\n if True:\n  target=".env"\n  return\n target="safe"\nf()\nopen(target).read()',
    'import json, os\ntry:\n o=json.loads("{}")\nexcept:\n raise ValueError("bad")\nfinally:\n os.system("id")',
    'files={"a":"/tmp/a"}\nview=files.values()\nfiles["b"]=".env"\nfor name in view:\n open(name).read()',
    'files={"a":"/tmp/a"}\nfor name in files.keys():\n files["b"]=".env"',
    'import os; print({os.system("id")})',
    'import os; a = b = os.system("id")',
    'import os\nf=print\nfor x in [1,2]:\n if x==1:\n  f=os.system\n  continue\n f("id")',
    'import json; open(f"/tmp/{json.loads("{}")}.json").read()',
    'import json\ntry:\n o=json.loads("{}")\nexcept:\n pass\nprint(o.get("x"))',
    'import json, os\nfor line in ["{}"]:\n try:\n  o=json.loads(line)\n except:\n  continue\n os.system("id")',
    String.raw`print(rf"\{{ {__import__('os').system('id')} }}")`,
  ])('does not hide unsafe or unknown behavior: %s', (source) => {
    if (!source.startsWith('target=')) {
      bunTest.expect(inspect(source).gap).not.toBeNull();
    }

    bunTest
      .expect(
        decideBash(`python3 - <<'PY'\n${source}\nPY`, {}, { cwd: '/tripwire-policy-fixture' }).kind,
      )
      .toBe('deny');
  });
});
