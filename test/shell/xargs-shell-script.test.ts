import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// `xargs -I{} sh -c '<script using {}>'` pastes each input item into the script text, so a file
// name that holds shell syntax runs as code. That stays blocked. The value passes safely as a
// positional parameter of a literal script. Names are fictional.

const decide = (command: string) =>
  decideBash(command, {}, { cwd: '/tripwire-policy-fixture', home: '/tripwire-home-fixture' });

bunTest.describe('a script that xargs fills in', () => {
  bunTest.test.each([
    "ls | xargs -I{} sh -c 'echo {}'",
    'ls | xargs -I{} bash -c "echo {}"',
    "ls | xargs -I {} sh -c 'wc -l {}'",
    "ls | xargs -I% sh -c 'echo %'",
    'ls | xargs -I{} sh -c \'echo "$1" {}\' _ {}',
    "find . -name '*.log' | xargs -I{} sh -c 'gzip {}'",
  ])('stays denied: %s', (command) => {
    bunTest.expect(decide(command).kind).toBe('deny');
  });

  bunTest.test('the denial tells the agent to pass the value as a positional parameter', () => {
    const decision = decide("ls | xargs -I{} sh -c 'echo {}'");
    const text = JSON.stringify(decision);

    bunTest.expect(text).toContain('positional parameter');
    bunTest.expect(text).toContain('xargs -I{} sh -c');
    bunTest.expect(text).toContain('_ {}');
    bunTest.expect(text).toContain('hostile');
  });

  bunTest.test('an ordinary computed script keeps the general message', () => {
    const text = JSON.stringify(decide('ls | xargs -I{} sh -c "$SCRIPT"'));

    bunTest.expect(text).toContain('computed at runtime');
    bunTest.expect(text).not.toContain('positional parameter');
  });
});

bunTest.describe('a literal quoted script with the item as a positional parameter', () => {
  bunTest.test.each([
    'ls | xargs -I{} sh -c \'echo "$1"\' _ {}',
    'ls | xargs -I{} sh -c \'wc -l "$1"\' _ {}',
    String.raw`ls | xargs -I{} bash -c 'printf "%s\n" "$1"' _ {}`,
    'ls | xargs -I% sh -c \'echo "$1"\' _ %',
    'ls | xargs -n1 sh -c \'echo "$1"\' _',
    'ls | xargs sh -c \'for f; do echo "$f"; done\' _',
    "find . -name '*.log' | xargs -I{} sh -c 'echo \"$1\"' sh {}",
  ])('allows: %s', (command) => {
    bunTest.expect(decide(command).kind).toBe('allow');
  });

  bunTest.test.each([
    'ls | xargs -I{} sh -c \'rm -rf "$1"\' _ {}',
    "ls | xargs -I{} sh -c 'rm -rf /' _ {}",
    "ls | xargs -I{} sh -c 'kill -9 -1' _ {}",
    'ls | xargs -I{} sh -c "$SCRIPT" _ {}',
    'ls | xargs -I{} sh -c \'eval "$1"\' _ {}',
  ])('still judges what the script does: %s', (command) => {
    bunTest.expect(decide(command).kind).toBe('deny');
  });
});
