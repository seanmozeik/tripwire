import * as bunTest from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';
import { analyzeBash, expandCandidates } from '../../src/lib/bash';
import { bashDeny } from '../../src/rules/bash-deny';

// Variables that hold one of a few known values: an assignment behind `&&` after a command that
// can fail, an `if` with two literal branches, or a loop over literals. The word stays dynamic, but
// every value is known, so rules judge each value. Names, paths, and contents are fictional.

const home = '/tripwire-home-fixture';
const repo = path.resolve(import.meta.dir, '../..');
const scratch = '/private/tmp/claude-1001/-fixture-project/session-1/scratchpad';

const kind = (command: string, cwd: string | null = repo): string =>
  decideBash(command, {}, { cwd, home }).kind;

const optionWordKind = (command: string): string =>
  bashDeny(analyzeBash(command, { cwd: repo, home })).kind;

const allowed = (commands: readonly string[], cwd?: string | null): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[], cwd?: string | null): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'deny']);
  }
};

bunTest.describe('rm of a variable assigned behind && after a command that can fail', () => {
  bunTest.test('allows a whole-word target that is unset or a safe literal', () => {
    allowed([
      `cd ${repo} && sed -i '' 's/a/b/' src/a.ts && OUT=${scratch}/out; rm -rf "$OUT"; bunx tsdown --out-dir "$OUT" src/index.ts`,
      `cd ${repo} && sed -i '' 's/a/b/' src/a.ts && OUT=${scratch}/out; rm -rf $OUT`,
      `true && OUT=${scratch}/out; rm -rf "$OUT"`,
      `false || OUT=${scratch}/out; rm -rf "$OUT"`,
      `cd ${repo} && OUT=${scratch}/out; rm -rf "$OUT"`,
      `OUT=${scratch}/out; rm -rf "$OUT"`,
      `if [ -d x ]; then OUT=/private/tmp/a; else OUT=/private/tmp/b; fi; rm -rf "$OUT"`,
      `for d in /private/tmp/a /private/tmp/b; do :; done; rm -rf "$d"`,
    ]);
  });

  bunTest.test('keeps denying every value that is unsafe', () => {
    denied([
      // The unset path leaves a root-level name behind the variable.
      `cd ${repo} && sed -i '' 's/a/b/' src/a.ts && OUT=${scratch}/out; rm -rf "$OUT/sub"`,
      `cd ${repo} && sed -i '' 's/a/b/' src/a.ts && OUT=${scratch}/out; rm -rf $OUT/`,
      `true && OUT=${scratch}/out; rm -rf "$OUT"/*`,
      // An unsafe literal on any path.
      `true && OUT=${home}/dev/app.main; rm -rf "$OUT"`,
      `if [ -d x ]; then OUT=/private/tmp/a; else OUT=${home}/dev; fi; rm -rf "$OUT"`,
      `if [ -d x ]; then OUT=/private/tmp/a; else OUT=/etc; fi; rm -rf "$OUT"`,
      `for d in /private/tmp/a ${home}/dev; do :; done; rm -rf "$d"`,
      // A value from a command, a variable that nothing assigns, a value that starts with a dash.
      'true && OUT=$(pwd); rm -rf "$OUT"',
      'rm -rf "$NEVER_ASSIGNED"',
      'true && OUT=-rf; rm "$OUT"',
      `if [ -d x ]; then OUT=-rf; else OUT=${scratch}/out; fi; rm $OUT`,
      // A second assignment to an unknown value replaces the known one.
      `true && OUT=${scratch}/out; OUT=$(pwd); rm -rf "$OUT"`,
      `true && OUT=${scratch}/out; read OUT; rm -rf "$OUT"`,
    ]);
  });

  bunTest.test('treats a name that the hook environment defines as unknown', () => {
    process.env['TRIPWIRE_FIXTURE_OUT'] = '/';

    try {
      denied([
        `true && TRIPWIRE_FIXTURE_OUT=${scratch}/out; rm -rf "$TRIPWIRE_FIXTURE_OUT"`,
        `true && TRIPWIRE_FIXTURE_OUT=${scratch}/out; rm -rf $TRIPWIRE_FIXTURE_OUT`,
      ]);
    } finally {
      delete process.env['TRIPWIRE_FIXTURE_OUT'];
    }
  });
});

bunTest.describe('dynamic-option-word', () => {
  bunTest.test('lets a word through when every value of its variable is a known path', () => {
    allowed([
      `true && S=${scratch}; cp features/x.tsx "$S/x.mine"`,
      `true && S=${scratch}; F=features/x.tsx; cp $F $S/x.mine`,
      `true && S=${scratch}; mv $S/a.txt $S/b.txt`,
      `if [ -d x ]; then S=/private/tmp/a; else S=/private/tmp/b; fi; cp x $S/y.txt`,
      `for d in /private/tmp/a /private/tmp/b; do rm -f $d/x.log; done`,
      `S=${scratch}; cp x $S.bak`,
    ]);
  });

  bunTest.test('does not report a variable that a sourced file may set before cp and mv', () => {
    for (const command of [
      '. env.sh; cp $S/fixtures/a.pdf $S/fixtures/b.pdf "$L/"',
      'source ./env.sh && cp $S/a.pdf "$S"/b.pdf dest/',
      '. env.sh; mv $S/a.txt $S/b.txt',
      '. env.sh; mv $S/a.txt dest/',
    ]) {
      bunTest.expect([command, optionWordKind(command)]).toEqual([command, 'allow']);
    }
  });

  bunTest.test('lets a variable through when its known value is a path with a pattern', () => {
    for (const command of [
      "S='/private/tmp/a*'; rm -f $S",
      "S='/private/tmp/a b'; cp x $S/y",
      "S='/private/tmp/a*'; cp $S dest/",
    ]) {
      bunTest.expect([command, optionWordKind(command)]).toEqual([command, 'allow']);
    }

    for (const command of ["S='a*'; rm -f $S", "S='-a*'; rm -f $S", "S='*'; rm -f $S"]) {
      bunTest.expect([command, optionWordKind(command)]).toEqual([command, 'deny']);
    }
  });

  bunTest.test('keeps reporting every other unknown word', () => {
    for (const command of [
      // No sourced file before the command.
      'cp $S/a.pdf $S/b.pdf dest/',
      // The tail must start with a slash, and rm keeps the stricter rule.
      '. env.sh; cp $S x',
      '. env.sh; cp $S-x/a b',
      '. env.sh; cp $S.bak b',
      '. env.sh; cp $S/a/$B dest/',
      '. env.sh; rm -f $S/x',
      '. env.sh; rm -rf $S',
      'for p in a b; do cp $p $S/x.mine; done',
      // A value that starts with a dash on one path.
      'true && S=-rf; rm $S/x',
    ]) {
      bunTest.expect([command, optionWordKind(command)]).toEqual([command, 'deny']);
    }
  });

  bunTest.test('accepts a known path with a pattern when more than 128 files match', () => {
    const directory = mkdtempSync(path.join(tmpdir(), 'tripwire-glob-'));

    try {
      for (let index = 0; index < 130; index += 1) {
        writeFileSync(path.join(directory, `st${index}.log`), 'log\n');
      }

      const command = `S=${directory}; rm -f $S/st*.log`;
      const program = analyzeBash(command, { cwd: repo });
      const word = program.invocations.find((candidate) => candidate.head === 'rm')?.words.at(-1);

      bunTest.expect(word?.kind).toBe('dynamic');
      bunTest.expect(word?.candidates).toEqual([`${directory}/st*.log`]);
      bunTest.expect(kind(command)).toBe('allow');
      bunTest.expect(kind(`S=${home}/dev; rm -f $S/st*.log`)).toBe('deny');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});

bunTest.describe('candidate expansion', () => {
  bunTest.test('judges a copy of a maybe-unset directory under every value', () => {
    allowed([
      `true && S=${scratch}; cp features/x.tsx "$S/x.mine"`,
      `true && S=${scratch}; cp features/x.tsx $S`,
      `true && S=${scratch}; cat "$S/x"`,
    ]);

    denied([
      `true && S=$HOME/.ssh; cp features/x.tsx "$S/x.mine"`,
      `if [ -d x ]; then S=${scratch}; else S=$HOME/.ssh; fi; cp x $S/y`,
      `true && S=${scratch}; echo x > "$S/x"`,
    ]);
  });

  bunTest.test('builds literal variants and drops an unquoted empty word', () => {
    const program = analyzeBash(`true && S=${scratch}; cp a $S b "$S"`, { cwd: repo, home });
    const seg = program.invocations.find((candidate) => candidate.head === 'cp');
    const variants = seg === undefined ? null : expandCandidates(seg);

    bunTest.expect(variants?.map((variant) => variant.tokens)).toEqual([
      ['cp', 'a', 'b', ''],
      ['cp', 'a', 'b', scratch],
      ['cp', 'a', scratch, 'b', ''],
      ['cp', 'a', scratch, 'b', scratch],
    ]);
  });

  bunTest.test('does not expand a command that has no computed word', () => {
    const [plain] = analyzeBash('cp a b', { cwd: repo, home }).invocations;

    bunTest.expect(plain === undefined ? undefined : expandCandidates(plain)).toBeNull();
  });
});

bunTest.describe('redirect targets with one unknown name part', () => {
  bunTest.test('allows a file name with literal text around the unknown part', () => {
    allowed([
      `cd ${repo} && for n in 1 2; do l=$(echo $n | tr a-z A-Z); echo x > fu-lead-$l.txt; done`,
      `cd ${repo} && for n in a b; do l=$(echo $n); echo x > "fu-lead-$l.txt"; done`,
      `cd ${repo} && l=$(date); echo x >> out-$l.log`,
      `S=${scratch}; (for i in 1 2; do echo x > "$S/st$i.log" & done)`,
      `S=${scratch}; (for i in $(seq 1 3); do sleep 1 & echo x > "$S/st$i.log"; done &)`,
      `for i in 1 2 3; do echo x > ${scratch}/run-$i.log; done`,
    ]);
  });

  bunTest.test('keeps denying an unknown start, a bare unknown part, or a protected name', () => {
    denied([
      ". env.sh; echo '{}' > $P/workers/and3.json",
      `cd ${repo} && l=$(date); echo x > $l`,
      `cd ${repo} && l=$(date); echo x > $l.txt`,
      `cd ${repo} && l=$(date); echo x > $l/out.txt`,
      `cd ${repo} && l=$(date); echo x > ${scratch}/$l`,
      `cd ${repo} && l=$(date); echo x > a$l$l`,
      `cd ${repo} && l=$(date); echo x > ../x$l`,
      `cd ${repo} && l=$(date); echo x > ~/x$l`,
      `cd ${repo} && l=$(date); echo x > .env$l`,
      `cd ${repo} && l=$(date); echo x > .zsh$l`,
      `cd ${repo} && l=$(date); echo x > id_rsa$l`,
      `cd ${repo} && l=$(date); echo x > $HOME/.ssh/key$l`,
      `cd ${repo} && l=$(date); echo x > ${home}/.ssh/authorized_keys$l`,
    ]);
  });

  bunTest.test('keeps denying a relative name when the working directory is unknown', () => {
    denied(['l=$(date); echo x > out-$l.txt'], null);
  });
});
