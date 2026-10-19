import type { ShellWord } from '../../bash';
import { isScriptPath } from './options';

// Subcommands of `deno` (deno --help). A bare word that is none of these and not a script path
// could be the value of a flag the table does not know, so it is not trusted as a script operand.
const DENO_SUBCOMMANDS = new Set([
  'run',
  'watch',
  'serve',
  'eval',
  'fmt',
  'lint',
  'test',
  'upgrade',
  'cache',
  'check',
  'info',
  'doc',
  'task',
  'bench',
  'compile',
  'coverage',
  'repl',
  'install',
  'uninstall',
  'types',
  'completions',
  'init',
  'create',
  'jupyter',
  'publish',
  'add',
  'remove',
  'outdated',
  'update',
  'deploy',
  'sandbox',
  'clean',
  'list',
  'link',
  'unlink',
  'approve-scripts',
  'lsp',
  'vendor',
  'bundle',
  'audit',
  'why',
  'transpile',
  'bump-version',
  'ci',
  'desktop',
  'x',
  'help',
]);

// Flags that do not change what the subcommand loads. Any other flag before the subcommand is an
// implicit `deno run` flag whose value could hide the subcommand word.
const GLOBAL_BOOL = /^(?:-q|--quiet|-h|--help|-V|--version|--unstable(?:-[a-z-]+)?)$/u;
const GLOBAL_VALUE = /^(?:-L|--log-level)$/u;

type DenoPlan =
  | { readonly kind: 'blocked'; readonly reason: string }
  | { readonly kind: 'eval'; readonly index: number }
  | { readonly kind: 'repl-eval'; readonly index: number }
  | { readonly kind: 'stdin' }
  | { readonly kind: 'subcommand'; readonly words: readonly ShellWord[] };

const blocked = (reason: string): DenoPlan => ({ kind: 'blocked', reason });

// `deno repl --eval code` evaluates its argument; any other REPL reads code from standard input.
const replPlan = (rest: readonly ShellWord[], offset: number): DenoPlan => {
  const evalIndex = rest.findIndex(
    (word) => word.value === '--eval' || word.value.startsWith('--eval='),
  );

  if (evalIndex !== -1 || rest.some((word) => word.value === '--eval-file')) {
    return rest[evalIndex]?.value === '--eval'
      ? { kind: 'repl-eval', index: offset + evalIndex }
      : blocked('deno repl --eval-file and --eval=value require review.');
  }

  return rest.some((word) => ['--help', '-h'].includes(word.value))
    ? { kind: 'subcommand', words: rest }
    : blocked('deno repl reads and runs code from standard input, which is not inspected.');
};

// Locate the subcommand and say how its inline source (if any) is carried. Indexes are positions
// in `words` after the executable name.
const denoPlan = (args: readonly ShellWord[]): DenoPlan => {
  let index = 0;

  for (; index < args.length; index += 1) {
    const word = args[index];

    if (word?.kind !== 'literal') {
      return blocked('A computed word before the deno subcommand is not inspected.');
    }

    if (word.value === '-') {
      return { kind: 'stdin' };
    }

    if (!word.value.startsWith('-')) {
      break;
    }

    if (GLOBAL_VALUE.test(word.value)) {
      index += 1;
    } else if (!GLOBAL_BOOL.test(word.value) && !word.value.includes('=')) {
      return blocked(
        `Deno option ${word.value} appears before the subcommand, so an inline eval could hide behind its value. Put the subcommand first.`,
      );
    }
  }

  const subcommand = args[index]?.value;

  if (subcommand === undefined) {
    return { kind: 'subcommand', words: [] };
  }

  if (!DENO_SUBCOMMANDS.has(subcommand) && !isScriptPath(subcommand)) {
    return blocked(`Deno subcommand ${subcommand} is not recognized.`);
  }

  if (subcommand === 'eval') {
    return { kind: 'eval', index };
  }

  const rest = args.slice(index + 1);

  if (subcommand === 'repl') {
    return replPlan(rest, index + 1);
  }

  if (rest.some((word) => word.value === '-')) {
    return { kind: 'stdin' };
  }

  return { kind: 'subcommand', words: args };
};

export { denoPlan, type DenoPlan };
