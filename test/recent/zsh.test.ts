import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';
import { analyzeBash } from '../../src/lib/bash';

const quote = (text: string): string => `'${text.replaceAll("'", String.raw`'\''`)}'`;
const zsh = (text: string): string => `zsh -c ${quote(text)}`;
const inspect = (text: string) => analyzeBash(zsh(text), { cwd: '/private/tmp' });

bunTest.describe('explicit zsh parameter splitting', () => {
  bunTest.test('splits literal command output into newline data arguments', () => {
    const program = inspect(`printf "%s\\n" \${(f)"$(printf "%s" "one\ntwo words\n")"}`);
    bunTest.expect(program.diagnostics).toEqual([]);
    bunTest
      .expect(program.invocations.at(-1)?.tokens)
      .toEqual(['printf', String.raw`%s\n`, 'one', 'two words']);
  });

  bunTest.test('splits a known scalar with the default zsh IFS', () => {
    const program = inspect(`FILES="one  two\nthree"; printf "%s\\n" \${=FILES}`);
    bunTest.expect(program.diagnostics).toEqual([]);
    bunTest
      .expect(program.invocations.at(-1)?.tokens)
      .toEqual(['printf', String.raw`%s\n`, 'one', 'two', 'three']);
  });

  bunTest.test('tokenizes known text as data and preserves zsh lexical quotes', () => {
    const program = inspect(`printf "%s\\n" \${(z)"$(printf "%s" "one 'two words' ; echo")"}`);
    bunTest.expect(program.diagnostics).toEqual([]);
    bunTest
      .expect(program.invocations.at(-1)?.tokens)
      .toEqual(['printf', String.raw`%s\n`, 'one', "'two words'", ';', 'echo']);
    bunTest.expect(program.invocations.map(({ head }) => head)).not.toContain('echo');
  });

  bunTest.test.each([
    `printf "%s\\n" \${(f)"$(rm -rf /)"}`,
    `printf "%s\\n" \${(z)"$(cat .env)"}`,
    `cat \${(f)"$(printf "%s" ".env")"}`,
    `rm -rf \${(f)"$(cat /tmp/audit-files.txt)"}`,
    `\${(f)"$(cat /tmp/audit-files.txt)"}`,
    `git \${(z)"$(printf "%s" "push --force origin main")"}`,
    `FILES="-rf /"; rm \${=FILES}`,
    `IFS=/; FILES="-rf /"; rm \${=FILES}`,
    `dist=/; rm -rf \${(f)dist}`,
    `printf "%s\\n" \${(z)"$(printf "%s" "unterminated'")"}`,
  ])('retains command, option, path, and tokenizer checks: %s', (source) => {
    bunTest.expect(decideBash(zsh(source), {}, { cwd: '/private/tmp' }).kind).toBe('deny');
  });

  bunTest.test.each([
    `printf "%s" \${(f)"$(printf "%s" "ok")"}`,
    `FILES=ok; printf "%s" \${=FILES}`,
  ])('does not accept zsh flags in the Bash dialect: %s', (source) => {
    bunTest.expect(decideBash(source, {}, { cwd: '/private/tmp' }).kind).toBe('deny');
  });

  bunTest.test(
    'preserves exact arrays and splits each element only with the explicit equal flag',
    () => {
      const array = `FILES=(\${(f)"$(printf "%s" "one\ntwo words")"} three); `;
      bunTest
        .expect(inspect(`${array}printf "%s" "$FILES[@]"`).invocations.at(-1)?.tokens)
        .toEqual(['printf', '%s', 'one', 'two words', 'three']);
      bunTest
        .expect(inspect(`${array}printf "%s" "$FILES"`).invocations.at(-1)?.tokens)
        .toEqual(['printf', '%s', 'one two words three']);
      bunTest
        .expect(inspect(`${array}printf "%s" \${=FILES}`).invocations.at(-1)?.tokens)
        .toEqual(['printf', '%s', 'one', 'two', 'words', 'three']);
    },
  );

  bunTest.test('retains untrusted array elements after a branch join', () => {
    bunTest
      .expect(
        decideBash(
          zsh('FILES=(/tmp/output); if test -f flag; then FILES=(/); fi; rm -rf $FILES'),
          {},
          { cwd: '/private/tmp' },
        ).kind,
      )
      .toBe('deny');
  });

  bunTest.test('allows unknown split output only as data under the normal command rules', () => {
    const decision = decideBash(
      zsh(`FILES=(\${(f)"$(git diff --name-only)"}); printf "%s" $FILES`),
      {},
      { cwd: '/private/tmp' },
    );

    bunTest.expect(decision.kind, decision.message).toBe('allow');
  });

  bunTest.test.each([
    'setopt SH_WORD_SPLIT; ',
    'unsetopt GLOB_SUBST; ',
    'emulate sh; ',
    'command setopt SH_WORD_SPLIT; ',
    'set -o SH_WORD_SPLIT; ',
    'options[SH_WORD_SPLIT]=on; ',
  ])('rejects unmodeled dialect option changes: %s', (prefix) => {
    bunTest
      .expect(
        decideBash(zsh(`${prefix}FILES="ok"; printf "%s" \${=FILES}`), {}, { cwd: '/private/tmp' })
          .kind,
      )
      .toBe('deny');
  });

  bunTest.test('rejects launcher options that change scalar splitting', () => {
    const source = 'FILES="dist/a /"; rm -rf $FILES';

    bunTest
      .expect(
        decideBash(`zsh -o SH_WORD_SPLIT -c ${quote(source)}`, {}, { cwd: '/private/tmp' }).kind,
      )
      .toBe('deny');
  });

  bunTest.test('keeps the lexical expansion bounded', () => {
    const source = `printf "%s" \${(z)"$(printf "%s" "${'word '.repeat(129)}")"}`;

    bunTest.expect(decideBash(zsh(source), {}, { cwd: '/private/tmp' }).kind).toBe('deny');
  });
});
