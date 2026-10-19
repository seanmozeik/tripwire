import * as bunTest from 'bun:test';

import { decide } from '../../src';

const shellDecision = (command: string) =>
  decide({
    cwd: '/tripwire-policy-fixture',
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command },
  });

const expectAllowed = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect(shellDecision(command).kind, command).toBe('allow');
  }
};

const expectDenied = (commands: readonly string[]): void => {
  for (const command of commands) {
    bunTest.expect(shellDecision(command).kind, command).toBe('deny');
  }
};

const messageOf = (command: string): string => {
  const decision = shellDecision(command);

  return decision.message;
};

bunTest.describe('computed arguments to harmless commands', () => {
  bunTest.test('allows guarded computed pathspecs for git add and git mv', () => {
    expectAllowed([
      'git add $(cat list.txt)',
      'git add -- $(cat list.txt)',
      'xargs git add -- < list.txt',
      'P=src/area; git add -- $P/a.ts $P/b.ts',
      'F=src/a.ts; git add $F',
      'while read from to; do git mv -- "$from" "$to"; done < moves.txt',
    ]);
  });

  bunTest.test('keeps computed git flags, subcommands, and unguarded operands blocked', () => {
    expectDenied([
      'git $VERB add a.ts',
      'git add $FLAG',
      'git add -$FLAG',
      'git add $FLAG -- a.ts',
      'git add $(find src -name "*.ts")',
      'xargs git add < list.txt',
      'git -c core.hooksPath=$HOOKS add -- a.ts',
      'while read from to; do git mv "$from" "$to"; done < moves.txt',
      'while read path; do git rm -- "$path"; done < list.txt',
      'git rm -- $(cat list.txt)',
    ]);
  });

  bunTest.test('allows plain chmod modes on a glob under a literal base', () => {
    expectAllowed([
      'S=scripts; chmod +x $S/*.sh',
      'S=scripts; chmod 755 "$S"/*.sh',
      'S=scripts; chmod 644 $S/*.md',
    ]);
  });

  bunTest.test('keeps risky or unresolved chmod arguments blocked', () => {
    expectDenied([
      'S=scripts; chmod -R +x $S/*.sh',
      'S=scripts; chmod u+s $S/*.sh',
      'S=scripts; chmod 4755 $S/*.sh',
      'S=scripts; chmod +x $S/**/*.sh',
      'S=/; chmod +x $S*',
      'chmod +x $UNKNOWN/*.sh',
      'chmod +x $(cat list.txt)',
      'chmod $MODE scripts/run.sh',
    ]);
    bunTest.expect(messageOf('chmod +x $UNKNOWN/*.sh')).toContain('literal directory');
  });

  bunTest.test('allows dd numeric operands computed from literal integers', () => {
    expectAllowed([
      'off=100; dd if=input.bin bs=1 skip=$((off-50)) count=10',
      'off=100; dd if=input.bin of=output.bin bs=1 seek=$((off*2)) count=10',
    ]);
  });

  bunTest.test('keeps computed dd targets and unresolved arithmetic blocked', () => {
    expectDenied([
      'dd if=input.bin bs=1 skip=$((off-50))',
      'off=100; dd if=input.bin of=$((off)) bs=1',
      'off=100; dd if=input.bin of=$TARGET',
      'dd if=input.bin bs=1 skip=$(( $(id -u) + 1 ))',
      'off=100; dd if=input.bin bs=1 skip=$((off-50)) of=/dev/disk2',
    ]);
  });

  bunTest.test('resolves wrapper functions that run "$@" at each literal call site', () => {
    expectAllowed([
      'run(){ echo "### $*"; "$@" 2>&1 | head -c 2500; }; run ls /tmp',
      'run(){ "$@"; }; run pwd; run ls',
      'g(){ git "$@"; }; g status',
    ]);
    expectDenied([
      'run(){ "$@"; }; run rm -rf /',
      'g(){ git "$@"; }; g reset --hard',
      'run(){ "$@"; }; run $COMMAND',
      'run(){ "$@"; }; run ls $PATH_ARG',
      'run(){ "$@"; }; run ls; run $COMMAND',
      'run(){ shift; "$@"; }; run first ls',
    ]);
    bunTest.expect(messageOf('run(){ "$@"; }; run $COMMAND')).toContain('call site');
  });

  bunTest.test('splits a literal command string expanded unquoted', () => {
    expectAllowed(["TOOL='mise exec -- node script.cjs'; $TOOL --version"]);
    expectDenied([
      "TOOL='rm -rf /'; $TOOL",
      'TOOL="ls $UNKNOWN"; $TOOL',
      "TOOL='ls *'; $TOOL",
      "TOOL='ls $(id)'; $TOOL",
    ]);
  });

  bunTest.test('explains unterminated backticks and zsh-only syntax', () => {
    const backtick = 'rg -n "needle `src/lib.ts" src';
    bunTest.expect(shellDecision(backtick).kind).toBe('deny');
    bunTest.expect(messageOf(backtick)).toContain('single quotes');

    const extendedGlob = 'setopt extendedglob; print -l hand/^(A|B|*.x)';
    bunTest.expect(shellDecision(extendedGlob).kind).toBe('deny');
    bunTest.expect(messageOf(extendedGlob)).toContain('zsh-only');
    bunTest.expect(messageOf(extendedGlob)).toContain('fd');
  });

  bunTest.test('keeps computed kill targets blocked and names the safe alternative', () => {
    for (const command of ['kill -TERM $(cat app.pid)', 'kill $PID']) {
      bunTest.expect(shellDecision(command).kind, command).toBe('deny');
      bunTest.expect(messageOf(command), command).toContain('kill <literal pid>');
    }
  });
});
