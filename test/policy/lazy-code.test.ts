import * as bunTest from 'bun:test';

import { addedLines } from '../../src/lib/diff';
import { lazyCode } from '../../src/rules/lazy-code';

const added = (newString: string, oldString = '') =>
  lazyCode({ file_path: '/x/widget.ts', old_string: oldString, new_string: newString });

bunTest.describe('lazy-code fallback marker', () => {
  bunTest.test.each([
    'const fallback = 1;',
    'function pick(value: string, fallback: string) {',
    'const result = value ?? fallback;',
    'return { fallback, other };',
    'const label = config.fallback;',
    'call(x, fallback)',
  ])('allows fallback as an identifier: %s', (line) => {
    bunTest.expect(added(line).kind).toBe('allow');
  });

  bunTest.test.each([
    '// fallback for now',
    'const x = 1; // fallback value',
    'const note = "temporary fallback";',
    "const note = 'temporary fallback';",
    '/* fallback */',
    ' * fallback until the API lands',
    'const value = `use fallback`;',
  ])('warns on fallback in a comment or string: %s', (line) => {
    bunTest.expect(added(line).kind).toBe('warn');
  });

  bunTest.test('warns on fallback in a hash comment', () => {
    const decision = lazyCode({
      file_path: '/x/tool.py',
      old_string: '',
      new_string: 'x = 1  # fallback for later',
    });

    bunTest.expect(decision.kind).toBe('warn');
  });

  bunTest.test.each([
    'const a = 1; // TODO: finish',
    'const placeholder = 1;',
    'throw new NotImplementedError();',
    '// not implemented',
  ])('keeps other markers: %s', (line) => {
    bunTest.expect(added(line).kind).toBe('warn');
  });

  bunTest.test('lists only the lines that matched', () => {
    const decision = added(
      ['const y = 1;', 'y <= composerTop;', '// fallback for now', 'const z = 2;'].join('\n'),
    );

    bunTest.expect(decision.kind).toBe('warn');
    bunTest.expect(decision.message).toContain('// fallback for now');
    bunTest.expect(decision.message).not.toContain('composerTop');
    bunTest.expect(decision.message).not.toContain('const z');
  });

  bunTest.test('a lone carriage return cannot join an unrelated line into the list', () => {
    const decision = added('// TODO: finish\ry <= composerTop;');

    bunTest.expect(decision.message).toContain('// TODO: finish');
    bunTest.expect(decision.message).not.toContain('composerTop');
    bunTest.expect(addedLines('', 'a\rb\r\nc')).toEqual(['a', 'b', 'c']);
  });
});
