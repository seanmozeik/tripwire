import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';

const stdin = (head: string, body: string) =>
  decideBash(`${head} <<'SCRIPT'\n${body}\nSCRIPT`, {}, { cwd: '/tripwire-policy-fixture' }).kind;

bunTest.test.each(['python3', 'python3 -u', 'python3 --'])(
  'bare Python stdin uses an empty argv[0] for %s',
  (cmd) => {
    bunTest.expect(stdin(cmd, 'import sys; open(sys.argv[0]+".env")')).toBe('deny');
    bunTest.expect(stdin(cmd, 'import sys; open(sys.argv[0]+"note.md")')).toBe('allow');
  },
);

bunTest.test.each(['node', 'node --input-type=module', 'node --'])(
  'bare node stdin has no argv[1] for %s',
  (cmd) => {
    const source =
      'const target=process.argv.length===1?".env":"ok";require("fs").readFileSync(target)';

    bunTest.expect(stdin(cmd, source)).toBe('deny');
    bunTest.expect(stdin(cmd, 'console.log(process.argv.length)')).toBe('allow');
  },
);

bunTest.test.each([
  'python3 -',
  'python3 -- -',
  'python3 /dev/stdin',
  'python3 -- /dev/fd/0',
  'python3 -W - -',
])('the real source operand determines the argument positions for %s', (cmd) => {
  bunTest.expect(stdin(`${cmd} .env`, 'import sys; open(sys.argv[1])')).toBe('deny');
  bunTest.expect(stdin(`${cmd} notes`, 'import sys; open(sys.argv[1])')).toBe('allow');
});

bunTest.test('the stdin device name survives Python argument binding', () => {
  const source = 'import sys; p=".env" if sys.argv[0]=="/dev/stdin" else "note"; open(p)';
  bunTest.expect(stdin('python3 /dev/stdin', source)).toBe('deny');
  bunTest.expect(stdin('python3 -', source)).toBe('allow');
});

bunTest.test('the Python -x header applies to a file operand only', () => {
  const source = 'open(".env")\nprint("ok")';
  bunTest.expect(stdin('python3 -x /dev/stdin', source)).toBe('allow');
  bunTest.expect(stdin('python3 -x -', source)).toBe('deny');
  bunTest.expect(stdin('python3 -x', source)).toBe('deny');
  bunTest.expect(stdin('python3 -x /dev/stdin', 'header line\nopen(".env")')).toBe('deny');
});

bunTest.test.each([
  '# coding: latin-1',
  '#!/bin/python\n# coding=utf_7',
  '# -*- coding: cp1252 -*-',
])('an unverified decoder cannot rewrite source %s', (header) => {
  bunTest.expect(stdin('python3 -', `${header}\nprint(1)`)).toBe('deny');
});

bunTest.test.each(['# coding: UTF-8', '#!/bin/python\n# coding=utf_8', '# -*- coding: ascii -*-'])(
  'known stdin decoder %s',
  (header) => {
    bunTest.expect(stdin('python3 -', `${header}\nprint(1)`)).toBe('allow');
    bunTest.expect(stdin('python3 -', `${header}\nopen(".env")`)).toBe('deny');
  },
);
