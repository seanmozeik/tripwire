import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const cwd = '/tripwire-policy-fixture';
const quote = (source: string): string => `'${source.replaceAll("'", String.raw`'\''`)}'`;
const python = (source: string): string => `python3 -c ${quote(source)}`;
const node = (source: string): string => `node -e ${quote(source)}`;
const decide = (command: string): string => decideBash(command, {}, { cwd }).kind;

bunTest.test.each([
  "x = 'x' * 10**12",
  'x = [0] * 10**10',
  'x = [0] * 10**8',
  'x = (0,) * 10**9',
  'for i in range(10**12): pass',
  'print(sum(range(10**15)))',
  'x = list(range(10**9))',
  'x = bytes(10**10)',
  'x = bytearray(10**10)',
  'import os\nos.urandom(10**10)',
  'x = 2 ** (10 ** 10)',
  'while True: pass',
  'while 1: pass',
  'import time\nwhile True:\n    time.sleep(1)',
  'import itertools\nfor _ in itertools.repeat(1): pass',
  "open('/dev/zero', 'rb').read()",
  "open('/dev/zero').read()",
  "open('/dev/urandom', 'rb').read()",
  "open('/dev/random', 'rb').read(10**10)",
])('unbounded Python allocation or loop is denied: %s', (source) => {
  bunTest.expect(decide(python(source)), source).toBe('deny');
});

bunTest.test.each([
  'const x = new Array(1e10).fill(0)',
  'const x = Array.from({ length: 1e10 })',
  "const s = 'a'.repeat(1e10)",
  "const s = 'x'.padEnd(1e10)",
  'const b = Buffer.alloc(1e10)',
  'const b = new Uint8Array(1e10)',
  'const b = new ArrayBuffer(2 ** 40)',
  'while (true) {}',
  'while (1) {}',
  'for (;;) {}',
  'for (let i = 0; ; i++) {}',
  'do {} while (true)',
  'setInterval(() => {}, 1000)',
  "require('fs').readFileSync('/dev/zero')",
  "require('fs').readFileSync('/dev/urandom')",
  "require('crypto').randomBytes(1e10)",
])('unbounded JavaScript allocation or loop is denied: %s', (source) => {
  bunTest.expect(decide(node(source)), source).toBe('deny');
});

bunTest.test.each([
  'for i in range(1000): print(i)',
  'print(sum(range(100)))',
  "print('-' * 40)",
  'x = [0] * 100',
  'x = [0] * (10**7)',
  "x = 'a' * (10**7)",
  'print(2**64)',
  'x = 10**9\nprint(x)',
  'import random\nprint(random.randint(1, 10**12))',
  'x = bytes(1024)',
  "data = open('/dev/stdin').read()",
  "text = open('notes.txt').read()\nprint(len(text))",
  'print(list(range(10**6))[:3])',
  'def f():\n    while True:\n        return 1\nf()',
  'while True:\n    if input_done():\n        break',
  "print(open('/dev/urandom', 'rb').read(16).hex())",
])('ordinary Python loops and sizes stay allowed or fail for another reason: %s', (source) => {
  const verdict = decideBash(python(source), {}, { cwd });

  bunTest.expect(verdict.message, source).not.toContain('never ends');
  bunTest.expect(verdict.message, source).not.toContain('ten million');
});

bunTest.test.each([
  "console.log('='.repeat(40))",
  'const b = Buffer.alloc(1024); console.log(b.length)',
  'for (let i = 0; i < 1000; i++) {}',
  'console.log(2 ** 53)',
  'while (true) { if (Math.random() > 0.5) break }',
  'function f() { while (true) { return 1 } } f()',
  'setTimeout(() => console.log(1), 10)',
  'process.once("SIGINT", () => process.exit(0)); setInterval(() => console.log("tick"), 1000)',
])('ordinary JavaScript loops and sizes stay allowed or fail for another reason: %s', (source) => {
  const verdict = decideBash(node(source), {}, { cwd });

  bunTest.expect(verdict.message, source).not.toContain('never ends');
  bunTest.expect(verdict.message, source).not.toContain('ten million');
});

bunTest.test('simple counted loops and small allocations are allowed', () => {
  bunTest.expect(decide(python('for i in range(1000): print(i)'))).toBe('allow');
  bunTest.expect(decide(python('print(sum(range(100)))'))).toBe('allow');
  bunTest.expect(decide(python('x = [0] * 100'))).toBe('allow');
  bunTest.expect(decide(node("console.log('='.repeat(40))"))).toBe('allow');
  bunTest.expect(decide(node('const b = Buffer.alloc(1024); console.log(b.length)'))).toBe('allow');
});
