import * as bunTest from 'bun:test';

import { splitEnvString } from '../../src/lib/bash/env-command';

const argv = (text: string): readonly string[] | string => {
  const result = splitEnvString(text);

  return 'error' in result ? result.error : result.argv;
};

bunTest.describe('splitEnvString', () => {
  bunTest.test('splits on whitespace and trims', () => {
    bunTest
      .expect(argv('  git   push\t--force\norigin  main '))
      .toEqual(['git', 'push', '--force', 'origin', 'main']);
  });

  bunTest.test('keeps quoted text together and keeps empty quoted arguments', () => {
    bunTest.expect(argv(`printf 'a b' "c d" ''`)).toEqual(['printf', 'a b', 'c d', '']);
    bunTest.expect(argv(`a'b'"c"`)).toEqual(['abc']);
  });

  bunTest.test('handles escapes inside and outside quotes', () => {
    bunTest.expect(argv(String.raw`a\_b`)).toEqual(['a', 'b']);
    bunTest.expect(argv(String.raw`"a\_b"`)).toEqual(['a b']);
    bunTest.expect(argv(String.raw`a\tb`)).toEqual(['a\tb']);
    bunTest.expect(argv(String.raw`\#a \$b \"c \\d`)).toEqual(['#a', '$b', '"c', String.raw`\d`]);
    bunTest.expect(argv(String.raw`'a\\b' 'a\nb'`)).toEqual([String.raw`a\b`, String.raw`a\nb`]);
  });

  bunTest.test('starts a comment only at the start of an argument', () => {
    bunTest.expect(argv('a #b c')).toEqual(['a']);
    bunTest.expect(argv('a#b c')).toEqual(['a#b', 'c']);
  });

  bunTest.test('reports strings that cannot be modelled', () => {
    for (const text of [
      String.raw`\${HOME}`.slice(1),
      '$HOME',
      '"$HOME"',
      String.raw`a\c`,
      String.raw`a\q`,
      'a\\',
      `'unterminated`,
      '"unterminated',
    ]) {
      bunTest.expect(typeof argv(text), text).toBe('string');
    }
  });

  bunTest.test('keeps a dollar sign inside single quotes literal', () => {
    bunTest.expect(argv(`printf '$HOME'`)).toEqual(['printf', '$HOME']);
  });
});
