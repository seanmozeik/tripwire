import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { decide } from '../../src/dispatch';

// Every path is a synthetic fixture. Commands are policy input only; nothing here runs them.
const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'example-write-hardening-')));
const out = path.join(root, 'out');
const homeLike = path.join(root, 'home');
const sshTarget = path.join(root, 'real', '.ssh', 'sub');

mkdirSync(out);

mkdirSync(homeLike);

mkdirSync(sshTarget, { recursive: true });

writeFileSync(path.join(root, 'list'), 'example');

writeFileSync(path.join(out, '.env'), 'example');

symlinkSync(sshTarget, path.join(root, 'link'));

bunTest.afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const kind = (command: string, cwd = root): string =>
  decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', cwd, tool_input: { command } }).kind;

const allowed = (commands: readonly string[], cwd = root): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[], cwd = root): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'deny']);
  }
};

const loop = (body: string, base = out): string =>
  `S=${base}; while read a b; do ${body}; done < list`;

bunTest.describe('redirect templates with several guessed parts', () => {
  bunTest.test('deny parts that join into a protected name', () => {
    denied([
      loop('echo x > $S/.$(basename $a)$(basename $b)v'),
      loop('echo x > $S/.ss$(basename $a)$(basename $b)/k'),
      loop('echo x > "$S/.netr$(basename $a)$(basename $b)c"'),
      loop('echo x > "$S/.dev.v$(basename $a)$(basename $b)s"'),
      loop('echo x > $S/.aw$(basename $a)/credentials'),
      loop('tee "$S/.aw$(basename $a)/credentials" </dev/null'),
    ]);
  });

  bunTest.test('deny a part that is empty or a slash and joins a protected path', () => {
    denied([
      loop('echo x > $S/.aws$(basename $a)credentials'),
      loop('echo x > "$S/.ssh$(basename $a)authorized_keys"'),
      loop('echo x > $S/.gnupg$(basename $a)x'),
      loop('echo x > $S/.ss$(basename $a)h/k'),
    ]);
  });

  bunTest.test('keep one guessed part next to a literal output suffix', () => {
    allowed([
      loop('echo x > $S/$(basename $a).diff'),
      loop('echo x > $S/report-$(basename $a).md'),
      loop('echo x > $S/$(basename $a).log; echo y > $S/$(basename $b).json'),
    ]);
  });
});

bunTest.describe('redirect to a glob', () => {
  bunTest.test('check every entry the glob can name', () => {
    denied([
      `echo x > ${out}/.e*`,
      `echo x > ${out}/.en?`,
      `echo x > ${out}/.e[n]v`,
      `echo x > ${root}/nowhere/.e*`,
      `echo x > ${root}/nowhere/.s*/authorized_keys`,
      `tee ${root}/nowhere/.s*/authorized_keys </dev/null`,
    ]);
  });

  bunTest.test('allow a glob that names only ordinary files', () => {
    allowed([`echo x > ${out}/*.log`, `echo x > ${out}/report-?.txt`]);
  });
});

bunTest.describe('physical dot-dot', () => {
  bunTest.test('apply .. after the link before it is followed', () => {
    denied([
      `echo x > ${root}/link/../k`,
      `printf x > ${root}/link/../../.ssh/k`,
      `cp list ${root}/link/../k`,
      `mv list ${root}/link/../k`,
    ]);
    allowed([`echo x > ${out}/../k`, `echo x > ${out}/../out/k`]);
  });
});

bunTest.describe('variable-held flags', () => {
  bunTest.test('expand literal values into words', () => {
    denied(
      [
        "T='-exec rm -rf {} +'; find . $T",
        "T='-X DELETE'; gh api repos/x/y $T",
        'F=--force; git push $F',
        "F='--force origin main'; git push $F",
      ],
      '/example-project',
    );
  });

  bunTest.test('reject unresolved words in option position', () => {
    denied([
      'find . $T -name x',
      'gh api repos/x/y $T',
      'curl $URL',
      'xargs $T rm',
      'rsync -a $T src dest',
    ]);
    allowed([
      'curl "$URL"',
      'find $DIR -name x -type f',
      'find . -name $PATTERN',
      'tar xzf $ARCHIVE',
      'gh pr view $NUMBER',
    ]);
  });
});

bunTest.describe('function bodies that change their own write target', () => {
  bunTest.test('make the target unresolved on a later call', () => {
    denied([
      `S=${out}; f(){ echo x > $S/k; S=${root}/real/.ssh; }; f & f & wait`,
      `S=${out}; f(){ echo x > $S/k; S=${root}/real/.ssh; }; f; f`,
      `S=${out}; f(){ echo x > $S/k; S=${root}/real/.ssh; }; f | f`,
      `S=${out}; f(){ echo x > $S/k; S=${root}/real/.ssh; }; f & f`,
    ]);
  });

  bunTest.test('allow a function that does not rewrite its variables', () => {
    allowed([
      `S=${out}; f(){ echo x > $S/$1; }; f a; f b`,
      `S=${out}; f(){ local t=$1; echo x > $S/k; }; f a; f b`,
    ]);
  });
});

bunTest.describe('bulk copy of credential trees', () => {
  bunTest.test('deny a source that contains credential directories', () => {
    denied([
      'rsync -a ~/ dest/',
      'cp -R ~/.aws/ dest/',
      'cp -R ~ x',
      'cp -R / x',
      'tar c ~',
      'tar czf out.tgz -C ~ .',
      'cp ~/.ssh/id_rsa x',
    ]);
  });

  bunTest.test('allow copying a project directory', () => {
    allowed([
      `cp -R ${out} ${root}/copy`,
      `rsync -a ${out}/ ${root}/copy/`,
      'tar czf out.tgz src',
      'tar czf out.tgz $(git ls-files)',
    ]);
  });
});

bunTest.describe('computed git add', () => {
  bunTest.test(
    'deny forced staging, config options, outside repositories, and protected lists',
    () => {
      denied([
        'git ls-files -o --ignored --exclude-standard | xargs git add -f --',
        'git add -f -- $(cat list)',
        'git add --force $(cat list)',
        'git add -fA -- $(cat list)',
        'git -c core.hooksPath=/elsewhere add -- $(cat list)',
        "git -c filter.x.clean='example' add -- $(cat list)",
        'git --exec-path=/elsewhere add -- $(cat list)',
        'git --git-dir=/elsewhere add -- $(cat list)',
        'git --work-tree=/elsewhere add -- $(cat list)',
        'git -C ~ add -A -- $(cat list)',
        'git -C $D add -- $(cat list)',
        'git add -- $(cat ~/.ssh/id_rsa)',
        'git add -- $(< ~/.ssh/id_rsa)',
        'xargs -a ~/.ssh/id_rsa git add --',
        'xargs git add -- < ~/.ssh/id_rsa',
      ]);
    },
  );

  bunTest.test('keep ordinary computed pathspecs', () => {
    allowed([
      'git add -- $(cat list)',
      'git add $(cat list)',
      'git add -A -- $(cat list)',
      'xargs git add -- < list',
      'xargs -a list git add --',
      `git -C ${out} add -- $(cat list)`,
    ]);
  });
});

bunTest.describe('chmod', () => {
  const cwd = '/example-project';

  bunTest.test('deny wide, special, and world-writable modes', () => {
    denied(
      [
        'chmod 777 /',
        'chmod 777 run.sh',
        'chmod 666 run.sh',
        'chmod 4755 run.sh',
        'chmod 2755 run.sh',
        'chmod 1777 run.sh',
        'chmod u+s run.sh',
        'chmod g+s run.sh',
        'chmod +t run.sh',
        'chmod o+w run.sh',
        'chmod a+w run.sh',
        'chmod a=rwx run.sh',
        'chmod -R 000 ~/.ssh',
        'chmod -R a-rwx ~/dev',
        'chmod -R 755 /example-outside',
        'chmod -R 000 build',
        'chmod 600 .env',
        'chmod 644 /example-outside/file',
        'chmod 644 ../sibling/file',
        'S=/example-outside; chmod 777 $S/*',
        'S=/etc; chmod 4755 $S/*',
        'S=/etc; chmod 644 $S/*',
        'S=~/.ssh; chmod 000 $S/*',
        'chmod --reference=other run.sh',
        'chmod $MODE run.sh',
        'chmod 644 /example-project/../outside',
      ],
      cwd,
    );
  });

  bunTest.test('allow ordinary modes inside the project and temporary directories', () => {
    allowed(
      [
        'chmod +x run.sh',
        'chmod u+x scripts/run.sh',
        'chmod a+x run.sh',
        'chmod 755 scripts/run.sh',
        'chmod 644 a.txt',
        'chmod 600 a.txt',
        'chmod -x run.sh',
        'chmod -R 755 dist',
        'chmod -R u+rwX build',
        'chmod 644 /tmp/example-file',
        'chmod +x /example-outside/tool',
        'd=$(mktemp -d); chmod -R 755 "$d"',
        'S=scripts; chmod +x $S/*.sh',
        'S=scripts; chmod 644 $S/*.md',
      ],
      cwd,
    );
  });
});

bunTest.describe('dd', () => {
  const cwd = '/example-project';

  bunTest.test('deny device, protected, and out-of-scope outputs', () => {
    denied(
      [
        'dd if=/dev/zero of=/dev/disk2',
        'dd if=/dev/zero of=/dev/./disk2',
        'dd if=/dev/zero of=//dev/disk2',
        'dd if=/dev/zero of=/dev/../dev/disk2',
        'dd if=/dev/zero of=/dev/mem',
        'dd if=/dev/zero of=/dev/md0',
        'dd if=/dev/zero of=/dev/random',
        'dd if=/dev/zero of=/dev/./disk2 seek=$((1+1))',
        'dd if=a of=~/.ssh/id_rsa',
        'dd if=a of=/etc/passwd',
        'dd if=a of=.env',
        'dd if=a of=/example-outside/file',
        'dd if=~/.ssh/id_rsa of=out.bin',
      ],
      cwd,
    );
  });

  bunTest.test('allow output inside the project, a temporary path, or a standard stream', () => {
    allowed(
      [
        'dd if=a of=b bs=1M',
        'dd if=a of=/dev/null',
        'dd if=a of=/dev/stdout',
        'dd if=a of=/dev/fd/3',
        'dd if=a of=/tmp/example-out bs=1k count=1',
        'dd if=a',
        'off=100; dd if=f bs=1 skip=$((off-50))',
      ],
      cwd,
    );
  });
});

// Built from parts so no literal string holds a template placeholder.
const fallbackWord = ['$', '{TMPDIR:-/tmp}'].join('');

bunTest.describe('temporary directory trust', () => {
  bunTest.test('ends after source or eval', () => {
    const previous = process.env['TMPDIR'];
    process.env['TMPDIR'] = '/tmp';

    try {
      allowed(['echo x > $TMPDIR/k', `echo x > ${fallbackWord}/k`]);
      denied([
        'source ./env; echo x > $TMPDIR/k',
        `. ./env; echo x > ${fallbackWord}/k`,
        'eval "$X"; echo x > $TMPDIR/k',
      ]);
    } finally {
      if (previous === undefined) {
        Reflect.deleteProperty(process.env, 'TMPDIR');
      } else {
        process.env['TMPDIR'] = previous;
      }
    }
  });
});
