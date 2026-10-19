import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// Commands that agents run all the time and that earlier builds refused. The test home is outside
// every temporary root, so paths below it are outside the write scope. Names are fictional.
const home = '/tripwire-home-fixture';
const savedHome = process.env['HOME'];

bunTest.beforeAll(() => {
  process.env['HOME'] = home;
});

bunTest.afterAll(() => {
  process.env['HOME'] = savedHome;
});

const project = `${home}/dev/app.main`;

const kind = (command: string, cwd: string = project): string =>
  decideBash(command, {}, { cwd, home }).kind;

const allowed = (commands: readonly string[], cwd?: string): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'allow']);
  }
};

const denied = (commands: readonly string[], cwd?: string): void => {
  for (const command of commands) {
    bunTest.expect([command, kind(command, cwd)]).toEqual([command, 'deny']);
  }
};

bunTest.describe('sed in-place edits', () => {
  bunTest.test('allows the BSD empty suffix, an attached suffix and multi-line scripts', () => {
    allowed([
      `sed -i '' 's/a/b/' src/index.ts`,
      `sed -i "" 's|a|b|' src/index.ts`,
      `sed -i '' -e 's/a/b/' src/index.ts`,
      `sed -i.bak 's/a/b/' src/index.ts`,
      `sed -i '' 's/yield* Schema(\\[x\\])/y/' test/live/one.test.ts`,
      `sed -i '' '5,6c\\\n  type Props,\n' src/index.ts`,
      `sed -i '' '3i\\\nimport type { X } from "x";\n' src/index.ts`,
      `sed -i '' 's/a/b/' src/a.ts && sed -i '' 's/c/d/' src/b.ts`,
    ]);
  });

  bunTest.test('does not read the script as a file after a detached suffix', () => {
    const gone = '/tripwire-missing-worktree/app';

    allowed([
      String.raw`cd ${gone} && sed -i '' 's/yield* Schema/y/' src/index.ts`,
      String.raw`cd ${gone} && sed -i '' 's/call(\[x\])/y/' src/index.ts && rg -n y src/index.ts`,
      `cd ${gone}; sed -i '' '5,6c\\\n  type Props,\n' src/index.ts`,
    ]);
  });

  bunTest.test('still checks the files after the script', () => {
    denied([
      `sed -i '' 's/a/b/' ${home}/.zshrc`,
      `sed -i '' -e 's/a/b/' ${home}/.zshrc`,
      `sed -i.bak 's/a/b/' ${home}/.zshrc`,
      `sed -i 's/a/b/' ${home}/.zshrc`,
      `sed -i '' 's/a/b/' src/index.ts ${home}/.zshrc`,
      `sed -i '' 's/a/b/' .env`,
      `sed -i '' 's/a/b/' ./.env`,
      `sed -i '' 's/a*/b/' .dev.vars`,
    ]);
  });
});

bunTest.describe('chmod below ~/dev', () => {
  bunTest.test('allows a project or worktree anywhere under ~/dev', () => {
    allowed(
      [
        `chmod 755 ${home}/dev/other.wt/app/tests/run-one.sh`,
        `chmod +x ${home}/dev/other/.git.feature-x/app/run-one.sh`,
        `chmod -R 755 ${home}/dev/other.wt`,
        `chmod 644 ${home}/dev/other.wt/notes.md`,
      ],
      '/tripwire-elsewhere',
    );
  });

  bunTest.test('still denies unsafe modes, wide recursion and protected targets', () => {
    denied(
      [
        `chmod 755 ${home}/Documents/run-one.sh`,
        `chmod -R 755 ${home}/dev`,
        `chmod -R 755 ${home}`,
        `chmod -R 755 ${home}/Documents`,
        `chmod 4755 ${home}/dev/other.wt/run-one.sh`,
        `chmod 777 ${home}/dev/other.wt/run-one.sh`,
        `chmod o+w ${home}/dev/other.wt/run-one.sh`,
        `chmod +x ${home}/dev/other/.git/hooks/pre-commit`,
        `chmod 755 ${home}/dev/other.wt/.env`,
        `chmod 755 ${home}/dev/other.wt/../../.zshrc`,
        `chmod 755 ${home}/.zshrc`,
      ],
      '/tripwire-elsewhere',
    );
  });
});

bunTest.describe('commands that only name a protected path', () => {
  bunTest.test('allows metadata and pathspec uses of .dev.vars and .env', () => {
    allowed([
      `git -C ${project} ls-files --error-unmatch workers/api/.dev.vars 2>&1 | tail -1; ls -la ${project}/workers/api/.dev.vars | cut -c1-60`,
      `git -C ${project} check-ignore -v workers/api/.dev.vars`,
      `git -C ${project} status --porcelain -- workers/api/.dev.vars`,
      `git -C ${project} diff --name-only -- workers/api/.dev.vars`,
      `ls -la workers/api/.dev.vars`,
      `stat workers/api/.dev.vars`,
      `test -f workers/api/.dev.vars && echo present`,
      `file workers/api/.dev.vars`,
      `wc -c workers/api/.dev.vars`,
    ]);
  });

  bunTest.test('still denies removing or writing the file', () => {
    denied([
      `trash ${project}/workers/api/.dev.vars`,
      `rm ${project}/workers/api/.dev.vars`,
      `echo x > ${project}/workers/api/.dev.vars`,
      `touch ${project}/workers/api/.dev.vars`,
    ]);
  });
});
