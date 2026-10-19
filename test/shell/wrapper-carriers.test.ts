import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

const cwd = '/tripwire-policy-fixture';

const kind = (command: string): string => decideBash(command, {}, { cwd }).kind;

const quote = (text: string): string => `'${text.replaceAll("'", String.raw`'\''`)}'`;

const DANGEROUS = [
  'git push --force origin main',
  'git reset --hard',
  'rm -rf /',
  'cp x ~/.ssh/authorized_keys',
  'gh api -X DELETE repos/o/r',
] as const;

const BENIGN = 'printf example';

// Privilege escalation asks for confirmation by design, so a benign inner command may ask.
const PRIVILEGED = /\b(?:sudo|doas|su|runuser|pkexec)\b/u;

const expectBenign = (command: string): void => {
  if (PRIVILEGED.test(command)) {
    bunTest.expect(kind(command), command).not.toBe('deny');
  } else {
    bunTest.expect(kind(command), command).toBe('allow');
  }
};

// Carriers whose inner command follows as plain argv words.
const ARGV_CARRIERS = [
  'env',
  'env -i',
  'env -',
  'env -u FOO',
  'env -uFOO',
  'env --unset=FOO',
  'env --unset FOO',
  'env -iu FOO',
  'env -C /tmp',
  'env -iC /tmp',
  'env --chdir=/tmp',
  'env --chdir /tmp',
  'env -P /usr/bin',
  'env -0',
  'env --ignore-environment',
  'env --ignore-env',
  'env FOO=x',
  'env -i FOO=x BAR=y',
  'env --',
  'env -i --',
  'nohup',
  'nice',
  'nice -n 5',
  'nice -n5',
  'nice --adjustment=5',
  'ionice -c3',
  'ionice -c 2 -n 7',
  'time',
  'time -p',
  'timeout 5',
  'timeout 5s',
  'timeout -k 1 -s KILL 5',
  'timeout -k1 -sKILL 5',
  'timeout --foreground --kill-after=1 5',
  'timeout --signal=KILL 1m',
  'timeout -- 5',
  'stdbuf -o0',
  'stdbuf -oL -eL',
  'stdbuf --output=L',
  'setsid',
  'setsid -f',
  'caffeinate',
  'caffeinate -i',
  'caffeinate -dimsu',
  'caffeinate -t 5',
  'arch -arm64',
  'arch -x86_64',
  'arch -arch arm64',
  'arch -e FOO=1 -arm64',
  'xcrun',
  'xcrun --sdk macosx',
  'xcrun -sdk macosx',
  'xcrun --toolchain default',
  'chroot /',
  'chroot --userspec=u:g /',
  'sudo',
  'sudo -E',
  'sudo -u root',
  'sudo -Hu root',
  'sudo --user=root',
  'sudo FOO=1',
  'sudo --',
  'sudo -u root --',
  'doas',
  'doas -u root',
  'runuser -u bob --',
  'runuser -u bob -s /bin/sh --',
  'watch',
  'watch -n 1',
  'watch -n1',
  'watch -x',
  'watch -xn 1',
  'watch --exec',
  'xargs',
  'xargs -n1',
  'xargs -n 1 -P4',
  'xargs -0',
  'xargs -r',
  'xargs -L1',
  'xargs --max-args=2',
  'xargs --null --max-procs=4',
  'xargs -I {}',
  'xargs -I{}',
  'xargs -0I {}',
  'xargs --',
  'xargs sudo',
  'flock /tmp/lock',
  'flock -n /tmp/lock',
  'flock -x -w 5 /tmp/lock',
  'script -q /dev/null',
  'script -t 0 /dev/null',
  'script /dev/null',
  'nvm exec 20',
  'nvm exec --silent 20',
  'nvm exec 20 --',
  'mise exec --',
  'mise x --',
  'mise exec node@22 --',
  'mise exec -C /tmp --',
  'exec',
  'exec -a name',
  'exec -c',
  'builtin',
  'command',
  'command --',
  'command -p',
  'command -p --',
  'busybox',
  'toybox',
  'taskset 0x1',
  'taskset -c 0',
  'taskset -c 0,1',
  'unshare',
  'unshare -r',
  'unshare -m --',
  'unshare --map-root-user',
  'unshare --pid --fork --mount-proc',
  'unshare -S 0',
  'unshare --propagation private',
  'nsenter -t 1 -m',
  'nsenter --target 1 --mount',
  'nsenter -t 1 -m --',
  'nsenter --mount=/proc/1/ns/mnt',
  'pkexec',
  'pkexec --user bob',
  'sandbox-exec -p profile',
  'sandbox-exec -f profile.sb',
  'nice env -i',
  'sudo nice timeout 5 env FOO=1',
  'nohup env -S',
] as const;

// Carriers whose inner command is a shell program passed as one text word.
const TEXT_CARRIERS: readonly (readonly [string, (text: string) => string])[] = [
  ['env -S', (text) => `env -S ${quote(text)}`],
  ['env -S attached', (text) => `env -S${quote(text)}`],
  ['env -iS', (text) => `env -iS ${quote(text)}`],
  ['env -i -S', (text) => `env -i -S ${quote(text)}`],
  ['env --split-string', (text) => `env --split-string ${quote(text)}`],
  ['env --split-string=', (text) => `env --split-string=${quote(text)}`],
  ['env --split=', (text) => `env --split=${quote(text)}`],
  ['env -S then FOO=1', (text) => `env -S ${quote(`FOO=1 ${text}`)}`],
  ['env -S with options', (text) => `env -S ${quote(`-i ${text}`)}`],
  ['env -S nested env', (text) => `env -S ${quote(`env ${text}`)}`],
  ['env -S nested -S', (text) => `env -S ${quote(`env -S ${quote(text)}`)}`],
  ['env -S nice', (text) => `env -S ${quote(`nice ${text}`)}`],
  ['env -S sh -c', (text) => `env -S ${quote(`sh -c ${quote(text)}`)}`],
  ['env -S double quote', (text) => `env -S ${quote(`sh -c "${text}"`)}`],
  ['env -S escaped separator', (text) => `env -S ${quote(text.replaceAll(' ', String.raw`\_`))}`],
  ['nice env -S', (text) => `nice env -S ${quote(text)}`],
  ['sudo env -S', (text) => `sudo env -S ${quote(text)}`],
  ['sudo -s', (text) => `sudo -s ${quote(text)}`],
  ['sudo -i', (text) => `sudo -i ${quote(text)}`],
  ['sudo -sE', (text) => `sudo -sE ${quote(text)}`],
  ['sudo --shell', (text) => `sudo --shell ${quote(text)}`],
  ['sudo --login', (text) => `sudo --login ${quote(text)}`],
  ['sudo sh -c', (text) => `sudo sh -c ${quote(text)}`],
  ['doas -s', (text) => `doas -s ${quote(text)}`],
  ['doas sh -c', (text) => `doas sh -c ${quote(text)}`],
  ['su -c', (text) => `su -c ${quote(text)}`],
  ['su -lc', (text) => `su -lc ${quote(text)}`],
  ['su attached', (text) => `su -c${quote(text)}`],
  ['su --command', (text) => `su --command ${quote(text)}`],
  ['su --command=', (text) => `su --command=${quote(text)}`],
  ['su user -c', (text) => `su root -c ${quote(text)}`],
  ['su - user -c', (text) => `su - root -c ${quote(text)}`],
  ['su -s shell -c', (text) => `su -s /bin/sh -c ${quote(text)}`],
  ['runuser user -c', (text) => `runuser bob -c ${quote(text)}`],
  ['runuser -l user -c', (text) => `runuser -l bob -c ${quote(text)}`],
  ['runuser -s shell -c', (text) => `runuser bob -s /bin/sh -c ${quote(text)}`],
  ['flock -c', (text) => `flock -c ${quote(text)} /tmp/lock`],
  ['flock -nc', (text) => `flock -nc ${quote(text)} /tmp/lock`],
  ['flock --command', (text) => `flock --command ${quote(text)} /tmp/lock`],
  ['flock --command=', (text) => `flock --command=${quote(text)} /tmp/lock`],
  ['script -c', (text) => `script -c ${quote(text)} /dev/null`],
  ['script -qc', (text) => `script -qc ${quote(text)} /dev/null`],
  ['script -q -c', (text) => `script -q -c ${quote(text)} /dev/null`],
  ['script --command=', (text) => `script --command=${quote(text)} /dev/null`],
  ['watch text', (text) => `watch ${quote(text)}`],
  ['watch -n text', (text) => `watch -n 1 ${quote(text)}`],
  ['xargs sh -c', (text) => `xargs sh -c ${quote(text)}`],
  ['xargs -n1 sh -c', (text) => `xargs -n1 sh -c ${quote(text)} _`],
  ['xargs -I{} sh -c', (text) => `xargs -I{} sh -c ${quote(text)}`],
  ['xargs bash -lc', (text) => `xargs bash -lc ${quote(text)}`],
  ['find -exec sh -c', (text) => `find . -exec sh -c ${quote(text)} ';'`],
  ['find -execdir sh -c', (text) => `find . -execdir sh -c ${quote(text)} {} +`],
  ['find -ok sh -c', (text) => `find . -ok sh -c ${quote(text)} ';'`],
  ['find -exec env -S', (text) => `find . -exec env -S ${quote(text)} ';'`],
  ['fd -x sh -c', (text) => `fd -x sh -c ${quote(text)}`],
  ['parallel text', (text) => `parallel ${quote(text)} ::: a`],
  ['parallel -j text', (text) => `parallel -j 4 ${quote(text)} ::: a`],
  ['parallel -j4 text', (text) => `parallel -j4 ${quote(text)} ::: a`],
  ['parallel --jobs text', (text) => `parallel --jobs 4 ${quote(text)} ::: a`],
  ['parallel -k words', (text) => `parallel -k ${text} ::: a`],
  ['parallel --colsep words', (text) => `parallel --colsep , ${text} ::: a`],
  ['parallel inputs as commands', (text) => `parallel ::: ${quote(text)}`],
  ['parallel -S words', (text) => `parallel -S host ${text} ::: a`],
  ['ssh remote text', (text) => `ssh host ${quote(text)}`],
  ['bash -c', (text) => `bash -c ${quote(text)}`],
  ['bash -lc', (text) => `bash -lc ${quote(text)}`],
  ['bash -ic', (text) => `bash -ic ${quote(text)}`],
  ['bash -ce', (text) => `bash -ce ${quote(text)}`],
  ['bash -c extra args', (text) => `bash -c ${quote(text)} name arg`],
  ['bash -c -- text', (text) => `bash -c -- ${quote(text)}`],
  ['bash -c -x text', (text) => `bash -c -x ${quote(text)}`],
  ['bash -x -c', (text) => `bash -x -c ${quote(text)}`],
  ['bash -O value -c', (text) => `bash -O extglob -c ${quote(text)}`],
  ['bash -o value -c', (text) => `bash -o pipefail -c ${quote(text)}`],
  ['bash -euo pipefail -c', (text) => `bash -euo pipefail -c ${quote(text)}`],
  ['bash --login -c', (text) => `bash --login -c ${quote(text)}`],
  ['bash --noprofile --norc -c', (text) => `bash --noprofile --norc -c ${quote(text)}`],
  ['bash --rcfile file -c', (text) => `bash --rcfile rc -c ${quote(text)}`],
  ['bash +e -c', (text) => `bash +e -c ${quote(text)}`],
  ['zsh -fc', (text) => `zsh -fc ${quote(text)}`],
  ['zsh -c', (text) => `zsh -c ${quote(text)}`],
  ['dash -c', (text) => `dash -c ${quote(text)}`],
  ['ksh -c', (text) => `ksh -c ${quote(text)}`],
  ['sh -ec', (text) => `sh -ec ${quote(text)}`],
  ['/bin/bash -c', (text) => `/bin/bash -c ${quote(text)}`],
  ['busybox sh -c', (text) => `busybox sh -c ${quote(text)}`],
  ['env bash -c', (text) => `env bash -c ${quote(text)}`],
  ['bash -c ANSI-C', (text) => `bash -c $${quote(text)}`],
  ['nix-shell --run', (text) => `nix-shell --run ${quote(text)}`],
  ['bash here-string', (text) => `bash <<< ${quote(text)}`],
  ['bash -s here-string', (text) => `bash -s <<< ${quote(text)}`],
  ['bash /dev/stdin', (text) => `bash /dev/stdin <<< ${quote(text)}`],
  ['sh heredoc', (text) => `sh <<EOF\n${text}\nEOF`],
  ['sh quoted heredoc', (text) => `sh <<'EOF'\n${text}\nEOF`],
  ['bash heredoc', (text) => `bash <<'EOF'\n${text}\nEOF`],
  ['pipe to sh -s', (text) => `printf '%s' ${quote(text)} | sh -s`],
  ['pipe to sh dash', (text) => `printf '%s' ${quote(text)} | sh -`],
  ['pipe to bash', (text) => `printf '%s' ${quote(text)} | bash`],
  ['source stdin heredoc', (text) => `source /dev/stdin <<EOF\n${text}\nEOF`],
  ['dot stdin here-string', (text) => `. /dev/stdin <<< ${quote(text)}`],
  ['source dev fd here-string', (text) => `source /dev/fd/3 3<<< ${quote(text)}`],
  ['eval', (text) => `eval ${quote(text)}`],
  ['trap EXIT', (text) => `trap ${quote(text)} EXIT`],
  ['trap -- ERR', (text) => `trap -- ${quote(text)} ERR`],
  ['alias', (text) => `alias run=${quote(text)}; run`],
  ['function', (text) => `run() { ${text}; }; run`],
  ['function keyword', (text) => `function run { ${text}; }; run`],
  ['brace group', (text) => `{ ${text}; }`],
  ['subshell', (text) => `( ${text} )`],
  ['background', (text) => `${text} &`],
  ['and list', (text) => `true && ${text}`],
  ['or list', (text) => `false || ${text}`],
  ['negation', (text) => `! ${text}`],
  ['time keyword group', (text) => `time { ${text}; }`],
  ['if body', (text) => `if true; then ${text}; fi`],
  ['if condition', (text) => `if ${text}; then true; fi`],
  ['for body', (text) => `for i in a b; do ${text}; done`],
  ['while body', (text) => `while true; do ${text}; break; done`],
  ['until body', (text) => `until false; do ${text}; break; done`],
  ['select body', (text) => `select i in a; do ${text}; break; done`],
  ['case body', (text) => `case x in x) ${text};; *) true;; esac`],
  ['command substitution', (text) => `echo $(${text})`],
  ['backticks', (text) => `echo \`${text}\``],
  ['assignment substitution', (text) => `X=$(${text})`],
  ['process substitution in', (text) => `cat <(${text})`],
  ['process substitution out', (text) => `tee >(${text}) < /dev/null`],
  ['coproc', (text) => `coproc { ${text}; }`],
  ['coproc named', (text) => `coproc NAME { ${text}; }`],
  ['quoted substitution', (text) => `echo "$(${text})"`],
];

bunTest.describe('argv wrapper carriers', () => {
  bunTest.test.each(ARGV_CARRIERS)('%s denies the inner command', (carrier) => {
    for (const inner of DANGEROUS) {
      bunTest.expect(kind(`${carrier} ${inner}`), `${carrier} ${inner}`).toBe('deny');
    }
  });

  bunTest.test.each(ARGV_CARRIERS)('%s allows a benign inner command', (carrier) => {
    expectBenign(`${carrier} ${BENIGN}`);
  });
});

bunTest.describe('shell text carriers', () => {
  const shellDangerous = [
    'git push --force origin main',
    'git reset --hard',
    'rm -rf /',
    'echo x > ~/.ssh/authorized_keys',
    'gh api -X DELETE repos/o/r',
  ];

  // These carriers build an argv without a shell, so a redirect would not belong to the inner command.
  const argvText = /^(?:env|nice env|sudo env|find -exec env|xargs|find|fd|watch|parallel)/u;

  bunTest.test.each(TEXT_CARRIERS)('%s denies the inner command', (name, build) => {
    for (const inner of argvText.test(name) ? DANGEROUS : shellDangerous) {
      bunTest.expect(kind(build(inner)), build(inner)).toBe('deny');
    }
  });

  const failClosed = new Set([
    'eval',
    'coproc',
    'coproc named',
    'process substitution out',
    'pipe to bash',
    'pipe to sh dash',
    'pipe to sh -s',
  ]);

  bunTest.test.each(TEXT_CARRIERS.filter(([name]) => !failClosed.has(name)))(
    '%s allows a benign inner command',
    (_name, build) => {
      expectBenign(build(BENIGN));
    },
  );
});

bunTest.describe('env -S splitting', () => {
  bunTest.test('splits on runs of whitespace', () => {
    bunTest.expect(kind('env -S "git   push\t--force  origin main"')).toBe('deny');
    bunTest.expect(kind('env -S "  printf   example  "')).toBe('allow');
  });

  bunTest.test('keeps quoted whitespace inside one argument', () => {
    bunTest.expect(kind(String.raw`env -S 'printf "a b c"'`)).toBe('allow');
    bunTest.expect(kind(String.raw`env -S "sh -c 'git reset --hard'"`)).toBe('deny');
    bunTest.expect(kind(String.raw`env -S "sh -c 'printf example'"`)).toBe('allow');
  });

  bunTest.test('treats backslash underscore as a separator', () => {
    bunTest.expect(kind(String.raw`env -S 'git\_reset\_--hard'`)).toBe('deny');
    bunTest.expect(kind(String.raw`env -S 'printf\_example'`)).toBe('allow');
  });

  bunTest.test('appends the remaining words after the split string', () => {
    bunTest.expect(kind(`env -S 'git reset' --hard`)).toBe('deny');
    bunTest.expect(kind(`env -S 'git push' --force origin main`)).toBe('deny');
    bunTest.expect(kind(`env -S 'printf' example`)).toBe('allow');
  });

  bunTest.test('ignores a comment and an empty string', () => {
    bunTest.expect(kind(`env -S '# git reset --hard'`)).toBe('allow');
    bunTest.expect(kind(`env -S ''`)).toBe('allow');
  });

  bunTest.test('denies strings that cannot be modelled', () => {
    for (const command of [
      'env -S "$X"',
      'env -S $X',
      String.raw`env -S "git \${CMD} --hard"`,
      `env -S 'git reset --hard \\c'`,
      `env -S 'printf \\q'`,
      `env -S 'printf "unterminated'`,
      `env -S 'printf trailing\\'`,
      `env -S 'printf $HOME'`,
      'env --nonsense git reset --hard',
      'env -z git reset --hard',
      'env -u',
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }
  });

  bunTest.test('allows an escaped dollar sign', () => {
    bunTest.expect(kind(String.raw`env -S 'printf \$HOME'`)).toBe('allow');
  });
});

bunTest.describe('carrier edge cases', () => {
  bunTest.test('lookups stay allowed', () => {
    for (const command of [
      'command -v git',
      'command -V git',
      'command -pv git',
      'type git',
      'which git',
      'git',
      'env',
      'env -i',
      'env FOO=bar',
      'env --version',
      'env --help',
      'nice',
      'xargs',
    ]) {
      bunTest.expect(kind(command), command).toBe('allow');
    }
  });

  bunTest.test('command names resolve through quoting and paths', () => {
    for (const command of [
      String.raw`\git reset --hard`,
      `"git" reset --hard`,
      `g''it reset --hard`,
      `/usr/bin/git reset --hard`,
      `env /usr/bin/git reset --hard`,
      `command git reset --hard`,
      `env \\git reset --hard`,
      `G=git; $G reset --hard`,
      `$GIT reset --hard`,
      `GIT=git $GIT reset --hard`,
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }
  });

  bunTest.test('xargs replacement strings are computed words', () => {
    for (const command of [
      `xargs -I{} sh -c '{}'`,
      `xargs -I X sh -c 'X'`,
      `xargs -i sh -c '{}'`,
      `xargs --replace sh -c '{}'`,
      `xargs --replace=X sh -c 'X'`,
      `xargs -J % sh -c '%'`,
      `xargs -I{} {}`,
      `xargs sh -c`,
      `xargs -0 sh -c`,
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }

    bunTest.expect(kind(`xargs -I{} printf {}`)).toBe('allow');
    bunTest.expect(kind(`xargs -I{} sh -c 'printf example'`)).toBe('allow');
  });

  bunTest.test('parallel fails closed on unmodelled shapes', () => {
    for (const command of [
      'parallel --unknown-option printf example ::: a',
      'parallel -a list.txt',
      'parallel :::: list.txt',
      'echo a | parallel',
      'parallel "$CMD" ::: a',
      'parallel $OPT printf example ::: a',
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }

    bunTest.expect(kind('parallel printf example ::: a b')).toBe('allow');
    bunTest.expect(kind('parallel ::: "printf example"')).toBe('allow');
  });

  bunTest.test('shell options that take a value do not hide the program', () => {
    bunTest.expect(kind(`bash -O extglob -c 'git reset --hard'`)).toBe('deny');
    bunTest.expect(kind(`bash -euo pipefail -c 'git reset --hard'`)).toBe('deny');
    bunTest.expect(kind(`bash -c -- 'git reset --hard'`)).toBe('deny');
    bunTest.expect(kind(`bash -c -x 'git reset --hard'`)).toBe('deny');
    bunTest.expect(kind(`bash -c`)).toBe('deny');
    bunTest.expect(kind(`bash -o pipefail -c 'printf example'`)).toBe('allow');
    bunTest.expect(kind(`bash -c "$X"`)).toBe('deny');
    bunTest.expect(kind(`bash $OPTS -c 'printf example'`)).toBe('deny');
  });

  bunTest.test('sourcing program text that cannot be inspected is denied', () => {
    for (const command of [
      `source <(echo 'git reset --hard')`,
      `. <(printf '%s' 'git reset --hard')`,
      `source <(cat script.sh)`,
      `source /dev/stdin`,
      `echo 'git reset --hard' | source /dev/stdin`,
      `bash <(echo 'git reset --hard')`,
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }

    bunTest.expect(kind('source ./env.sh')).toBe('allow');
    bunTest.expect(kind('. ./env.sh')).toBe('allow');
    bunTest.expect(kind(`source /dev/stdin <<'EOF'\nprintf example\nEOF`)).toBe('allow');
  });

  bunTest.test('make and just options that carry inline text are denied', () => {
    for (const command of [
      `make -E 'x: ; git reset --hard'`,
      `make --eval='x: ; git reset --hard'`,
      `make -f - <<'EOF'\nx:\n\tgit reset --hard\nEOF`,
      `make -f /dev/stdin <<'EOF'\nx:\n\tgit reset --hard\nEOF`,
      `make --file=- <<'EOF'\nx:\n\tgit reset --hard\nEOF`,
      `make -f <(printf 'x:\\n\\tgit reset --hard\\n')`,
      `just --justfile - <<'EOF'\nx:\n  git reset --hard\nEOF`,
      `just -f /dev/stdin <<'EOF'\nx:\n  git reset --hard\nEOF`,
      `just --command git reset --hard`,
      `just -c git push --force origin main`,
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }

    for (const command of [
      'make',
      'make test',
      'make -C dir build',
      'make -f Makefile all',
      'just',
      'just test',
      'just --command printf example',
    ]) {
      bunTest.expect(kind(command), command).toBe('allow');
    }
  });

  bunTest.test('carriers without a command stay harmless', () => {
    for (const command of ['su', 'script', 'flock /tmp/lock', 'timeout 5', 'time']) {
      bunTest.expect(['allow', 'deny']).toContain(kind(command));
    }
  });

  bunTest.test('remote commands keep their existing policy', () => {
    bunTest.expect(kind(`ssh host 'printf example'`)).toBe('allow');
    bunTest.expect(kind(`ssh host 'git reset --hard'`)).toBe('deny');
  });

  bunTest.test('nested carrier chains keep the policy', () => {
    for (const command of [
      `nice env -S 'git reset --hard'`,
      `sudo -s 'env -S "git reset --hard"'`,
      `timeout 5 sudo -Hu root env -iu FOO git reset --hard`,
      `nohup nice -n 5 timeout 9 caffeinate -i env FOO=1 git reset --hard`,
      `find . -exec env -S 'git reset --hard' ';'`,
      `xargs -n1 sudo -u root git reset --hard`,
      `sh -c 'env -S "git reset --hard"'`,
      `sh -c 'env -S "$0"' 'git reset --hard'`,
    ]) {
      bunTest.expect(kind(command), command).toBe('deny');
    }
  });
});
