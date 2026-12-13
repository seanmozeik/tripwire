import * as bunTest from 'bun:test';

import { decideBash } from '../../../src/dispatch';
import { analyzeCode } from '../../../src/lib/code/analyze';
import { replacement } from '../../../src/lib/code/literals/replace';
import { textValue } from '../../../src/lib/code/values';

const cwd = '/tripwire-policy-fixture';

bunTest.test('literal substitutions match JavaScript, including dollars and empty searches', () => {
  for (const input of ['', 'xyzxy', 'xy💡x', 'a $$b', 'xx']) {
    for (const match of ['', 'x', 'xy', '$', 'b', '💡']) {
      for (const template of [
        '',
        'x',
        '$',
        '$$',
        '$&',
        '$`',
        "$'",
        '$1',
        '$<abc>',
        '$|',
        '$$$&$1$2',
        "$`-$&-$'",
        '$$$$`',
        "a$`$'$&",
      ]) {
        for (const name of ['replace', 'replaceAll'] as const) {
          const expected = input[name](match, template);
          const result = replacement(input, name, [textValue(match), textValue(template)], false);
          bunTest.expect(result).toEqual(textValue(expected));
        }
      }
    }
  }
});

const command = (name: string) =>
  `node - <<'SRC'\nrequire("fs").readFileSync(${JSON.stringify(name)}.replace("e","$&"))\nSRC`;

bunTest.test('file reads after JS replacements go back through policy', () => {
  const source = 'const fs=require("fs"); fs.readFileSync("x".replace("x","$&"))';
  bunTest
    .expect(analyzeCode('javascript', source, [], cwd).operations)
    .toMatchObject([{ kind: 'read', path: 'x' }]);

  bunTest.expect(decideBash(command('example.txt'), {}, { cwd }).kind).toBe('allow');
  bunTest.expect(decideBash(command('.env'), {}, { cwd }).rule).toBe('read-env');
});

bunTest.test('an expanding prefix is bounded before replacement', () => {
  const huge = 'a'.repeat(65_536);

  bunTest
    .expect(replacement(huge, 'replaceAll', [textValue(''), textValue('$&'.repeat(32_768))], false))
    .toEqual({ kind: 'text' });

  for (const template of ["$'", '$`', '$&$&', '$$$$']) {
    bunTest
      .expect(replacement(huge, 'replaceAll', [textValue('a'), textValue(template)], false))
      .toEqual({ kind: 'text' });
  }
});

bunTest.test('Python empty search moves across characters and treats dollars literally', () => {
  bunTest
    .expect(analyzeCode('python', 'open("💡a".replace("","$&",2))', [], cwd).operations)
    .toMatchObject([{ kind: 'read', path: '$&💡$&a' }]);
});
