import * as bunTest from 'bun:test';
import path from 'node:path';

import { decideBash } from '../../src/dispatch';

// `kill` targets that come from `lsof -t`, `pgrep` or a PID file, and `caffeinate` as a wrapper.
// A PID that comes from any other computation stays blocked. Names and numbers are fictional.

const home = '/tripwire-home-fixture';
const repo = path.resolve(import.meta.dir, '../..');

const decide = (command: string) => decideBash(command, {}, { cwd: repo, home });

const allowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect([command, decide(command).kind]).toEqual([command, 'deny']);
  }
};

bunTest.describe('kill with a target from a command that prints PIDs', () => {
  bunTest.test('allows a command substitution of lsof -t, pgrep or a PID file', () => {
    allowed([
      'kill $(lsof -t -i :3000)',
      'kill -9 $(lsof -tnP -iTCP:3000 -sTCP:LISTEN)',
      'kill -TERM $(lsof -ti :3000)',
      'kill -s KILL $(lsof -t -i :3000)',
      'kill "$(lsof -t -i :3000)"',
      'kill $(lsof -t -i :3000) 2>/dev/null; true',
      'kill $(lsof -t -i :3000 2>/dev/null || true)',
      'kill $(lsof -t +D /srv/example-app)',
      'kill $(lsof -t -c example-daemon)',
      'kill $(lsof -t /var/run/example.sock)',
      'kill $(pgrep -f vite)',
      'kill -9 $(pgrep -fx "example worker")',
      'kill $(cat /private/tmp/example.pid)',
      'kill $(cat run/app.pid)',
      'kill $(lsof -t -i :3000 | sort -u)',
      'kill $(lsof -t -i :3000 | head -n 1)',
      'kill $(lsof -t -i :3000) $(pgrep -f vite)',
      'kill 4242',
      'kill -9 4242 4343',
      'kill -l',
    ]);
  });

  bunTest.test('allows a loop over such substitutions', () => {
    allowed([
      'for p in $(lsof -t -i :3000); do kill $p; done',
      'for p in $(lsof -t -i :3000 | sort -u); do kill -TERM $p; done',
      'for p in $(pgrep -f vite) $(lsof -ti :3000); do kill -9 "$p"; done',
      'for p in $(lsof -t -i :3000); do kill $p 2>/dev/null; done',
      'for p in 4242 4343; do kill $p; done',
    ]);
  });

  bunTest.test('allows xargs kill fed by such commands', () => {
    allowed([
      'lsof -t -i :3000 | xargs kill',
      'lsof -ti :3000 | xargs kill -9',
      'pgrep -f vite | xargs kill -9',
      'lsof -t -i :3000 | sort -u | xargs -r kill',
      'cat app.pid | xargs kill',
    ]);
  });
});

bunTest.describe('kill keeps blocking PIDs that Tripwire cannot account for', () => {
  bunTest.test('denies every way to signal all processes or the init process', () => {
    denied([
      'kill -9 -1',
      'kill -KILL -1',
      'kill -s KILL -1',
      'kill -- -1',
      'kill 0',
      'kill -9 0',
      'kill 1',
      'kill -9 1',
      'kill 4242 1',
      'kill -9 -4242',
      'kill $(lsof -t -i :3000) 0',
    ]);
  });

  bunTest.test('denies a PID from an arbitrary computation', () => {
    denied([
      'kill $PID',
      'kill -9 $PID',
      'kill "$PID"',
      'kill $PIDS',
      'kill $(echo 1)',
      'kill $(echo 4242)',
      'kill $(cat ids.txt)',
      'kill $(cat /etc/hosts)',
      'kill $(cat "$FILE.pid")',
      'kill $(lsof -t -i :3000) $PID',
      'kill $(lsof -t -i :3000; echo -9 -1)',
      'kill $(lsof -t -i :3000 | xargs echo -9 -1)',
      'kill $(lsof -t -i :3000 && echo -1)',
      'kill $(ps -o pid= -p 1)',
      'kill $(pgrep -f vite | tr " " "-")',
      'kill $SIG $(pgrep -f vite)',
    ]);
  });

  bunTest.test('denies lsof and pgrep calls that select every process', () => {
    denied([
      'kill $(lsof -t)',
      'kill $(lsof -t -i)',
      'kill $(lsof -t -u example-user)',
      'kill $(lsof -t -r 5 -i :3000)',
      'kill $(lsof -i :3000)',
      'kill $(lsof -t -i "$SPEC")',
      'kill $(pgrep .)',
      'kill $(pgrep -f ".*")',
      'kill $(pgrep)',
      'kill $(pgrep -u example-user)',
      'kill $(pgrep -l vite)',
      'kill $(pgrep -f vite -P 1)',
      'kill $(pgrep "$PATTERN")',
    ]);
  });

  bunTest.test('denies a loop whose variable is not a printed PID', () => {
    denied([
      'for p in $(echo 1); do kill $p; done',
      'for p in $(lsof -t -i :3000); do p=1; kill $p; done',
      'for p in $(lsof -t -i :3000); do read p; kill $p; done',
      'for p in $(lsof -t -i :3000); do kill -9 -$p; done',
      'for p in $(lsof -t -i :3000); do kill $p$p; done',
      'for p in $(lsof -t -i :3000) 1; do kill $p; done',
      'for p in $(lsof -t -i :3000); do :; done; kill $q',
      'for p in $(lsof -t -i :3000); do :; done; kill $p',
      'if true; then p=1; fi; for q in $(lsof -t -i :3000); do kill $p; done',
      'for p in $(lsof -t -i :3000; echo -1); do kill $p; done',
      'for p in $(cat ids.txt); do kill $p; done',
      'for p in $PIDS; do kill $p; done',
    ]);
  });

  bunTest.test('denies xargs kill fed by anything else', () => {
    denied([
      'ls | xargs kill',
      'echo 1 | xargs kill',
      'lsof -t -i :3000 | tee out.txt | xargs kill',
      'lsof -t -i :3000 | grep -v 4242 | xargs kill',
      'xargs kill < pids.txt',
      'xargs kill',
      'pgrep . | xargs kill',
      'lsof -t | xargs kill -9',
    ]);
  });
});

bunTest.describe('pkill and killall', () => {
  bunTest.test('allows a named process or pattern', () => {
    allowed([
      'pkill -f vite',
      'pkill node',
      'pkill -9 -f "bun run dev"',
      'killall node',
      'killall -9 example-daemon',
      'pkill -TERM -P 22057; kill -TERM 22057',
      'pkill -P 22057',
      'pkill -9 -g 4242',
      'pkill -s 4242',
      'pkill -t ttys004',
      'pkill -P22057',
      'pkill -u maya -f vite',
      'pkill -P 1 -f vite',
      'pkill -9 -f vite',
      'pkill -KILL -U maya -f "example worker"',
      'killall -u maya example-daemon',
      'killall -s example-daemon',
      'killall -9 -q example-daemon',
      'killall -c example-daemon',
    ]);
  });

  bunTest.test('denies a call that matches every process', () => {
    denied([
      'pkill .',
      "pkill -f '.*'",
      'pkill -9 .',
      'pkill',
      'pkill -9',
      'killall',
      "pkill -P '*'",
      'pkill -u',
      'pkill -P "$PPID_VALUE" .',
      'pkill -P 4242 .',
      "pkill ''",
      'pkill -f ^',
    ]);
  });

  // A user, group, launchd or init selector names a whole population, so it is not a target.
  bunTest.test('denies a selector that names many processes when no pattern follows', () => {
    denied([
      'pkill -u maya',
      'pkill -U maya',
      'pkill -U 1001',
      'pkill -Umaya',
      'pkill -G staff',
      'pkill -P 1',
      'pkill -P 0',
      'pkill -P1',
      'pkill -g 0',
      'pkill -g 1',
      'pkill -t -',
      'pkill -u maya -P 1',
      'killall -u maya',
      'killall -c .',
      'pkill 22057',
      'pkill -f 1',
      'pkill -u maya maya',
      'pkill -f -U maya maya',
    ]);
  });

  bunTest.test('allows a selector that names one parent, group, session or terminal', () => {
    allowed(['pkill -P 4242', 'pkill -P 4242,4243', 'pkill -g 4242', 'pkill -t ttys004']);
  });

  // MacOS pkill, pgrep and killall stop reading options at the first operand. In
  // `pkill -f vite -U maya -P 1` the words `-U`, `maya`, `-P` and `1` are four more patterns.
  bunTest.test('denies an option after the first pattern', () => {
    denied([
      "pkill -KILL -f 'sleep 600' -U maya -P 1",
      "pkill -f 'sleep 600' -U maya",
      'pkill vite -9',
      'pkill -f vite -P 4242',
      'pkill -f vite -x',
      'pkill vite -- -f',
      'killall example-daemon -u maya',
      'killall example-daemon -9',
      'killall example-daemon -s',
    ]);
  });

  bunTest.test('allows the same options before the pattern', () => {
    allowed([
      "pkill -KILL -f -U maya -P 4242 'sleep 600'",
      "pkill -KILL -U maya -P 1 -f 'sleep 600'",
      'pkill -f -- vite',
      'pkill -- vite',
      'pkill -f vite worker',
      'killall -u maya example-daemon',
    ]);
  });
});

// A pattern that is part of the home directory path, or the user name, matches every process
// that was started from the home directory. The home path comes from the hook environment.
bunTest.describe('pkill and killall patterns that name the home directory', () => {
  const mayaHome = '/srv/example-home/maya';
  const decideHome = (command: string) => decideBash(command, {}, { cwd: repo, home: mayaHome });

  bunTest.test('denies a pattern that is the user name or part of the home path', () => {
    for (const command of [
      'pkill -f maya',
      'pkill -f MAYA',
      'pkill -f /srv/example-home/maya',
      'pkill -f example-home',
      'pkill -f /srv/',
      'killall maya',
    ]) {
      bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'deny']);
    }
  });

  bunTest.test('allows a specific pattern', () => {
    for (const command of [
      "pkill -f 'sleep 600'",
      'pkill -f vite',
      'pkill -f /srv/example-home/maya/dev/app',
    ]) {
      bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'allow']);
    }
  });
});

bunTest.describe(
  'pattern judgement: computed words, regex branches, short and system paths',
  () => {
    const mayaHome = '/srv/example-home/maya';
    const decideHome = (command: string) => decideBash(command, {}, { cwd: repo, home: mayaHome });

    bunTest.test('denies a pattern that Tripwire cannot read', () => {
      for (const command of [
        'pkill -f $USER',
        'pkill -f "$(whoami)"',
        'pkill -f $HOME',
        'pkill -f ~',
        'P=maya; pkill -f $P',
        'P="sleep 600"; pkill -f $P',
        'killall $NAME',
      ]) {
        bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'deny']);
      }
    });

    bunTest.test('judges every branch of a regex pattern', () => {
      for (const command of [
        "pkill -f 'maya|vite'",
        "pkill -f 'vite|1'",
        "pkill -f '(maya|1)'",
        String.raw`pkill -f 'vite\|maya'`,
        "pkill -f 'sl*p'",
        "pkill -f '[a-z]'",
        "pkill -f '.+'",
      ]) {
        bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'deny']);
      }
    });

    bunTest.test('denies a short pattern and a part of a system or home path', () => {
      for (const command of [
        'pkill -f se',
        'pkill -f ee',
        'pkill -f maya',
        'pkill -f may',
        'pkill -f srv',
        'pkill -f Users',
        'pkill -f Library',
        'pkill -f System',
        'pkill -f usr',
        'pkill -f /private',
      ]) {
        bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'deny']);
      }
    });

    bunTest.test('applies the same judgement where pgrep feeds a kill', () => {
      for (const command of [
        'kill -9 $(pgrep -f maya)',
        'pgrep -f maya | xargs kill -9',
        'kill $(pgrep -f "vite|1")',
        "bash -c 'pkill -f maya'",
        "sh -c 'pkill -f maya'",
      ]) {
        bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'deny']);
      }
    });

    bunTest.test('allows a specific pattern in any of these forms', () => {
      for (const command of [
        "pkill -KILL -f '[s]leep 600'",
        "pkill -f'sleep 600'",
        'pkill -P 1 -f vite',
        'pkill -U maya node',
        'pkill -f "vite|webpack"',
        'kill -9 $(pgrep -f vite)',
        'pgrep -f vite | xargs kill -9',
        "bash -c 'pkill -f vite'",
        'pkill -fl node',
      ]) {
        bunTest.expect([command, decideHome(command).kind]).toEqual([command, 'allow']);
      }
    });
  },
);

bunTest.describe('the same trap through kill, xargs and pgrep', () => {
  bunTest.test('denies negative PIDs and a pgrep with options after the pattern', () => {
    denied([
      'kill -- -1',
      'kill -9 -- -1',
      'kill -- -4242',
      'kill -9 -4242',
      'kill $(pgrep -f vite -U maya)',
      "pgrep -f 'sleep 600' -U maya -P 1 | xargs kill",
      'pgrep -f vite -U maya | xargs kill',
    ]);
  });

  bunTest.test('allows pgrep with options before the pattern', () => {
    allowed(['pgrep -f vite | xargs kill', 'kill $(pgrep -f vite)']);
  });
});

bunTest.describe('caffeinate', () => {
  bunTest.test('unwraps like the other wrappers and treats -w as a pure wait', () => {
    allowed([
      'caffeinate -w 4242 ; echo done',
      'caffeinate -w 4242',
      'caffeinate -w $(pgrep -f vite); echo done',
      'caffeinate -i -w 4242 sleep 1',
      'caffeinate -i -t 100 sleep 1',
      'caffeinate -t 60',
      'caffeinate -dimsu echo hello',
      'caffeinate -s -u echo hello',
      'caffeinate echo hello',
      'caffeinate',
    ]);
  });

  bunTest.test('judges the command that caffeinate runs', () => {
    denied([
      `caffeinate -i rm -rf ${home}/dev`,
      'caffeinate -w 4242 rm -rf /',
      'caffeinate -i $CMD',
      'caffeinate -t 60 kill -9 -1',
      'caffeinate -x echo hello',
      'caffeinate -w',
      'caffeinate -i -w',
    ]);
  });
});
