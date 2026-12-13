import * as bunTest from 'bun:test';

import { filenamePattern, pathPattern } from '../../src/lib/filename-pattern';

bunTest.test.each([
  ['*', '', true],
  ['a*', 'ab', true],
  ['*.txt', 'n.txt', true],
  ['?.txt', '💡.txt', true],
  ['[!a-z]', 'é', true],
  ['[α-ζ]', 'β', true],
  ['[!a-z]', 'q', false],
  ['[a-z]', '1', false],
  ['[^a]', '^', true],
  ['[^a]', 'b', false],
  ['[[]', '[', true],
  ['[]]', ']', true],
  ['[?]', '?', true],
  ['[*]', 'x', false],
  ['[abc', '[abc', true],
  ['a{b,c}', 'ab', false],
  ['a*b?c*', 'aab💡c', true],
  ['*x*', 'x', true],
  ['a**a', 'aaa', true],
  ['[a-]', '-', true],
  ['[z-a]', 'z', false],
  ['[z-a!]', 'e', true],
  ['[z-a!e]', 'e', false],
  ['[z-a!e]', 'a', true],
  ['[z-a!-c]', 'b', true],
  ['[z-a!-c]', '-', false],
  ['[z-a!-c]', 'c', false],
  ['[!z-a!]', '!', false],
  ['?', '\n', true],
  ['!notes', '!notes', true],
] satisfies [string, string, boolean][])(
  'matches Python filename pattern %#',
  (pattern, value, expected) => {
    bunTest.expect(filenamePattern(pattern)?.(value)).toBe(expected);
  },
);

bunTest.test('path patterns preserve hidden and recursive listing semantics', () => {
  const home = '/home/example';
  const file = `${home}/.ssh/id_rsa`;
  bunTest.expect(pathPattern(`${home}/*/*`, { recursive: false })?.(file)).toBe(false);
  bunTest
    .expect(pathPattern(`${home}/*/*`, { recursive: false, includeHidden: true })?.(file))
    .toBe(true);
  bunTest.expect(pathPattern(`${home}/.s[s]h/id_?sa`, { recursive: false })?.(file)).toBe(true);
  bunTest.expect(pathPattern(`${home}/**/id_*`, { recursive: true })?.(file)).toBe(true);
  bunTest.expect(pathPattern('a/**/b', { recursive: true })?.('a/b')).toBe(true);
  bunTest.expect(pathPattern('a/**/b', { recursive: false })?.('a/b')).toBe(false);
  bunTest.expect(pathPattern('a/**/b', { recursive: true })?.('a/c/d/b')).toBe(true);
});

bunTest.test('long patterns and repeated wildcard misses are bounded', () => {
  bunTest.expect(filenamePattern('a*'.repeat(513))).toBeNull();
  bunTest.expect(pathPattern('/a'.repeat(4097), { recursive: true })).toBeNull();
  bunTest.expect(filenamePattern(`${'a*'.repeat(400)}x`)?.('a'.repeat(1024))).toBe(false);
});
