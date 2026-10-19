import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decide } from '../../src/dispatch';
import { analyzeBash } from '../../src/lib/bash';

// Every path is a synthetic fixture. Commands are policy input only; nothing here runs them.
const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'example-redirect-vars-')));
const out = path.join(root, 'out');
const other = path.join(root, 'other');
const protectedDirectory = path.join(root, 'protected');
const mirror = path.join(root, 'm');

mkdirSync(out);

mkdirSync(other);

mkdirSync(path.join(mirror, 'a'), { recursive: true });

mkdirSync(path.join(mirror, 'b'));

mkdirSync(protectedDirectory);

writeFileSync(path.join(mirror, 'a/one.txt'), 'example');

writeFileSync(path.join(root, 'list'), 'example');

symlinkSync(protectedDirectory, path.join(root, 'link-to-protected'));

symlinkSync('.env', path.join(out, 'alias'));

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const inspect = (command: string, cwd = root): string =>
  decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', cwd, tool_input: { command } }).kind;

const withTmpdir = (value: string | undefined, run: () => void): void => {
  const previous = process.env['TMPDIR'];

  if (value === undefined) {
    Reflect.deleteProperty(process.env, 'TMPDIR');
  } else {
    process.env['TMPDIR'] = value;
  }

  try {
    run();
  } finally {
    if (previous === undefined) {
      Reflect.deleteProperty(process.env, 'TMPDIR');
    } else {
      process.env['TMPDIR'] = previous;
    }
  }
};

const allowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, inspect(command)]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, inspect(command)]).toEqual([command, 'deny']);
  }
};

bunTest.describe('loops that write under a literal directory', () => {
  bunTest.test('enumerate a literal word list', () => {
    allowed([
      `S=${out}; for f in a b c; do printf x > $S/$f.md; done`,
      `S=${out}; for f in a b c; do printf x > "$S/$f.md"; done`,
    ]);
    denied([
      `S=${out}; for f in a .env c; do printf x > $S/$f; done`,
      `S=${out}; for f in a ../protected/.env; do printf x > $S/$f; done`,
      `S=${out}; for f in a b; do printf x > $S/$f.pem; done`,
      `S=${protectedDirectory}/.ssh; for f in a b; do printf x > $S/$f.md; done`,
      `S=${out}; for f in a $UNKNOWN; do printf x > $S/$f.md; done`,
    ]);
  });

  bunTest.test('accept one dynamic segment under a literal directory', () => {
    allowed([
      `S=${out}; while read p; do echo > $S/$(basename $p).diff; done < list`,
      `S=${out}; while read p; do echo > "$S/$(basename "$p" .md).diff"; done < list`,
      `S=${out}; while read p; do echo > $S/\${p##*/}.diff; done < list`,
      `S=${out}; for f in ${mirror}/a/*.txt; do echo > $S/$(basename $f).diff; done`,
      `S=${out}; while read p; do echo > $S/../other/$(basename $p).diff; done < list`,
    ]);
  });

  bunTest.test('reject a dynamic part that could add a slash, dots, or a protected name', () => {
    denied([
      `S=${out}; while read p; do echo > $S/$p.diff; done < list`,
      `S=${out}; while read p; do echo > $S/$p; done < list`,
      `S=${out}; while read p; do echo > $S/$p/x; done < list`,
      `S=${out}; while read p; do echo > $S/$(basename $p); done < list`,
      `S=${out}; while read p; do echo > $S/.$(basename $p); done < list`,
      `S=${out}; while read p; do echo > $S/\${p#*/}.diff; done < list`,
      `S=${out}; while read p; do echo > $S/\${p%%/*}.diff; done < list`,
      `S=${out}; while read p; do echo > $S/$(dirname $p).diff; done < list`,
      `S=${out}; while read p; do echo > $S/$(basename $p).pem; done < list`,
      `S=${out}; while read p; do echo > $S/$(basename $p).local; done < list`,
      `S=${out}; while read p; do echo > $S/.env.$(basename $p); done < list`,
      `S=${protectedDirectory}/.ssh; while read p; do echo > $S/$(basename $p).diff; done < list`,
      `S=${out}; while read p; do echo > $S/$p.diff; S=${protectedDirectory}/.ssh; done < list`,
      `S=${out}; while read p; do echo > $S/$(basename $p).diff; S=${protectedDirectory}/.ssh; done < list`,
    ]);
  });

  bunTest.test('keep a split operand from becoming extra files', () => {
    allowed([`S=${out}; while read p; do tee "$S/$(basename $p).diff" </dev/null; done < list`]);
    denied([`S=${out}; while read p; do tee $S/$(basename $p).diff </dev/null; done < list`]);
  });

  bunTest.test('treat a glob of a literal directory as one segment', () => {
    allowed([
      `S=${out}; for f in $S/*.txt; do echo > $f.bak; done`,
      `for f in ${out}/*.txt; do echo > $f.bak; done`,
    ]);
    denied([
      `S=${out}; for f in $S/*; do echo > $f; done`,
      `S=${out}; for f in $S/*.pem; do echo > $f; done`,
      `S=${protectedDirectory}/.ssh; for f in $S/*.txt; do echo > $f.bak; done`,
      `for f in ${out}/*.txt; do S=${protectedDirectory}/.ssh; echo > $S/$f.bak; done`,
    ]);
  });

  bunTest.test('refuse a changing variable that a later pass reaches', () => {
    denied([
      `Y=${out}; while true; do echo > $Y/x; Y=${protectedDirectory}/.ssh; done`,
      `X=${out}; Y=${out}; while true; do echo > $X/x; X=$Y; Y=${protectedDirectory}/.ssh; done`,
    ]);
  });
});

bunTest.describe('lexical dot-dot against a literal base', () => {
  bunTest.test('resolves before the safety check', () => {
    allowed([
      `S=${out}; echo hi > $S/../other/out.txt`,
      `S=${out}; echo hi > "$S/../out.txt"`,
      `S=${out}/nested; echo hi > $S/../out.txt`,
    ]);
  });

  bunTest.test('still denies escapes into protected paths', () => {
    denied([
      `S=${out}; echo hi > $S/../protected/.ssh/key`,
      `S=${out}; echo hi > $S/../.env`,
      `S=${out}; echo hi > $S/../../../../../../.ssh/key`,
      `S=${out}; echo hi > $S/../out/alias`,
    ]);
  });

  bunTest.test('refuses to pop a symlink, whose real parent differs', () => {
    const link = path.join(root, 'link-to-protected');

    denied([`S=${link}; echo hi > $S/../out.txt`, `S=${link}; echo hi > $S/../.env`]);
    bunTest.expect(inspect(`S=${link}; echo hi > $S/x.txt`)).toBe('allow');
    bunTest.expect(inspect(`S=${path.join(link, '.ssh')}; echo hi > $S/x`)).toBe('deny');
  });
});

bunTest.describe('TMPDIR from the hook environment', () => {
  const macTemp = '/private/var/folders/zz/example/T/';

  bunTest.test('is a safe temporary tree', () => {
    withTmpdir(macTemp, () => {
      allowed([
        'echo hi > $TMPDIR/x',
        'echo hi > "$TMPDIR/x"',
        `echo hi > \${TMPDIR}/x`,
        `echo hi > \${TMPDIR:-/tmp}/x`,
        'mkdir -p "$TMPDIR/sub" && cp -R example/ "$TMPDIR/sub/"',
      ]);
      denied([
        'echo hi > $TMPDIR/../.ssh/key',
        'echo hi > $TMPDIR/.env',
        'echo hi > $TMPDIR/k.pem',
        'TMPDIR=$OTHER; echo hi > $TMPDIR/x',
        'unset TMPDIR; echo hi > $TMPDIR/x',
      ]);
    });
  });

  bunTest.test('is read from the process environment only', () => {
    withTmpdir(undefined, () => {
      denied(['echo hi > $TMPDIR/x', `echo hi > \${TMPDIR:-/tmp}/x`]);
    });
    withTmpdir('/Users/example/not-temporary', () => {
      denied(['echo hi > $TMPDIR/x']);
    });
    withTmpdir(`${macTemp}../../..`, () => {
      denied(['echo hi > $TMPDIR/x']);
    });
    withTmpdir(macTemp, () => {
      denied(['echo hi > $HOME_LIKE/x', `echo hi > \${OTHER:-/tmp}/x`]);
      bunTest
        .expect(
          analyzeBash('echo $TMPDIR', { cwd: root, tmpdir: '/tmp' }).invocations[0]?.words[1]
            ?.value,
        )
        .toBe('/tmp');
    });
  });

  bunTest.test('does not disable the trusted mktemp rule or let a script inherit trust', () => {
    withTmpdir(macTemp, () => {
      allowed(['d=$(mktemp -d); rm -rf "$d"']);
      denied(['TMPDIR=/etc; d=$(mktemp -d); rm -rf "$d"']);
    });
  });
});

bunTest.describe('functions called with literal arguments', () => {
  bunTest.test('bind positional parameters, including in background statements', () => {
    allowed([
      `S=${out}; f(){ echo > $S/$1.txt; }; f a & wait`,
      `S=${out}; f(){ echo > $S/$1.txt; }; f a; f b`,
      `S=${out}; f(){ echo > $S/$1.txt; }; (f a) & (f b) & wait`,
    ]);
    denied([
      `S=${out}; f(){ echo > $S/$1.txt; }; f .env`,
      `S=${out}; f(){ echo > $S/$1; }; f .env & wait`,
      `S=${out}; f(){ echo > $S/$1.txt; }; f "$UNKNOWN" & wait`,
      `S=${out}; f(){ echo > $S/$1.txt; }; f ../../.ssh/key & wait`,
    ]);
  });
});

bunTest.describe('file transfers between literal variables', () => {
  bunTest.test('allow a glob under a literal base as a source', () => {
    allowed([
      `M=${mirror}; cp $M/a/* $M/b/`,
      `M=${mirror}; cp "$M/a/"* "$M/b/"`,
      `M=${mirror}; cp -R $M/a $M/b`,
      `A=${mirror}/a; B=${mirror}/b; cp -R $A $B`,
      'M=/example/missing; cp $M/a/* $M/b/',
    ]);
  });

  bunTest.test('require the destination to resolve and stay unprotected', () => {
    denied([
      `M=${mirror}; cp $M/a/* $UNKNOWN/`,
      `M=${mirror}; cp $M/a/* ${protectedDirectory}/.ssh/`,
      `M=${protectedDirectory}/.ssh; cp ${mirror}/a/* $M/`,
      `M=${mirror}; cp $M/a/* $M/b/.env`,
      `M=${out}; cp ${mirror}/a/* $M/alias`,
      `M=${mirror}; cp $M/a/ssh_* ~/.ssh/`,
    ]);
  });

  bunTest.test('accept rsync with a literal list file and literal ends', () => {
    allowed([
      `rsync -a --files-from=${root}/list ${mirror}/a/ ${mirror}/b/`,
      `S=${mirror}/a; D=${mirror}/b; rsync -a --files-from=${root}/list $S/ $D/`,
    ]);
    denied([
      `rsync -a --files-from=- ${mirror}/a/ ${mirror}/b/`,
      `rsync -a --files-from=host:list ${mirror}/a/ ${mirror}/b/`,
      `rsync -a --files-from=${root}/list ${mirror}/a/ host:/x/`,
      `rsync -a --files-from=${root}/list ${mirror}/a/ ${protectedDirectory}/.ssh/`,
      `rsync -a --files-from=${protectedDirectory}/.ssh/list ${mirror}/a/ ${mirror}/b/`,
      `rsync -a --files-from="$UNKNOWN" ${mirror}/a/ ${mirror}/b/`,
    ]);
  });

  bunTest.test('accept symlinks when both ends resolve', () => {
    allowed([
      `ln -s ${mirror}/a ${out}/link`,
      `ln -sfn "$(readlink -f ${mirror}/a)" ${out}/link`,
      `A=${mirror}/a; ln -sfn "$(readlink -f $A)" ${out}/link`,
      `ln -sfn "$(realpath ${mirror}/a)" ${out}/link`,
    ]);
    denied([
      `ln -sfn "$(readlink -f ${mirror}/missing)" ${out}/link`,
      `ln -sfn "$(readlink -f ${mirror}/a)" ${protectedDirectory}/.ssh/link`,
      `ln -sfn "$(readlink -f ${root}/link-to-protected/.ssh/id)" ${out}/link`,
      `ln -sfn "$(readlink -f ${mirror}/a)" ${out}/alias`,
      `ln -sfn "$(readlink -f $UNKNOWN)" ${out}/link`,
      `ln -sfn "$(readlink ${mirror}/a)" ${out}/link`,
      `ln -s ${mirror}/a ${out}/.env`,
    ]);
  });
});

bunTest.describe('relative redirects after cd', () => {
  bunTest.test('use the literal directory after other commands and in groups', () => {
    allowed([
      `git status; cd ${out} && echo hi > x.txt`,
      `echo a; ls | head; cd ${out}; echo hi > x.txt`,
      `cd ${root} && (cd out && echo hi > x.txt) &`,
      `(git status; cd ${out}; echo hi > x.txt) & wait`,
      `{ cd ${out}; echo hi > x.txt; } & wait`,
      `S=${out}; echo a; (cd $S && echo hi > x.txt) &`,
    ]);
  });

  bunTest.test('stay denied when the directory or the target is not safe', () => {
    denied([
      `git status; cd ${protectedDirectory} && echo hi > .env`,
      `git status; cd ${root}/missing && echo hi > x.txt`,
      `git status; cd "$UNKNOWN" && echo hi > x.txt`,
      `(cd ${other}; cd ${protectedDirectory}; echo hi > .env) &`,
      `cd ${out} && echo hi > ../protected/.ssh/key`,
    ]);
    // A background cd never reaches the next statement, so the redirect uses the starting cwd.
    bunTest.expect(inspect(`(cd ${protectedDirectory}) & echo hi > x.txt`)).toBe('allow');
  });
});
