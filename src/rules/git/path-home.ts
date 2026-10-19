import type { ShellWord } from '../../lib/bash';

// `PATH` and `HOME` choose which `less`, `ssh`, hook interpreter, or
// `~/.gitconfig` a Git command finds. That only matters when the subcommand
// can start one of them. A plain read-only command ignores both variables, so
// `export PATH=$tool/node_modules/.bin:$PATH` before `git diff` is ordinary.

interface LocationContext {
  readonly subcommand: string;
  readonly subArgs: readonly string[];
  /** Source offset where the Git invocation starts; assignments from here on are inline. */
  readonly invocationStart: number | undefined;
}

const READ_ONLY_COMMANDS: ReadonlySet<string> = new Set([
  'status',
  'diff',
  'log',
  'show',
  'ls-files',
  'rev-parse',
  'blame',
  'grep',
  'ls-tree',
  'cat-file',
  'for-each-ref',
  'merge-base',
]);

const MUTATING_FLAG =
  /^(?:-[a-zA-Z]*[dDmMcCu]|--(?:delete|move|copy|force|set-upstream|unset-upstream|edit-description|set-url|add|rename|remove|prune|set-head|set-branches|update))/u;

const LISTING_FLAG = /^(?:-l|--list|--show-current)$/u;

const BRANCH_VIEW_FLAG =
  /^(?:-[avr]+|--all|--remotes|--verbose|--(?:no-)?color|--(?:no-)?column|--format=.*|--sort=.*)$/u;

const isReadOnlyBranch = (args: readonly string[]): boolean =>
  !args.some((argument) => MUTATING_FLAG.test(argument)) &&
  (args.some((argument) => LISTING_FLAG.test(argument)) ||
    args.every((argument) => BRANCH_VIEW_FLAG.test(argument)));

const isReadOnlyRemote = (args: readonly string[]): boolean =>
  args.every((argument) => /^(?:-v|--verbose)$/u.test(argument));

const isReadOnlyConfig = (args: readonly string[]): boolean =>
  args.some((argument) => argument === '--get' || argument === '--get-all') &&
  !args.some((argument) =>
    /^--(?:unset|unset-all|add|replace-all|edit|file|global=)/u.test(argument),
  );

const ignoresLocation = (context: LocationContext): boolean => {
  if (READ_ONLY_COMMANDS.has(context.subcommand)) {
    return true;
  }

  switch (context.subcommand) {
    case 'branch': {
      return isReadOnlyBranch(context.subArgs);
    }

    case 'remote': {
      return isReadOnlyRemote(context.subArgs);
    }

    case 'config': {
      return isReadOnlyConfig(context.subArgs);
    }

    default: {
      return false;
    }
  }
};

// A literal tool directory prepended to the existing PATH: `<dir>/bin:$PATH`,
// `<dir>/.bin:$PATH`, or `<dir>/node_modules/.bin:$PATH`, where `<dir>` may
// start with one variable or `~`.
const TOOL_DIRECTORY_PATH =
  /^PATH=(?:\$\{?[A-Za-z_]\w*\}?|~)?(?:\/[\w@%+=,.-]+)*\/(?:node_modules\/\.bin|\.bin|bin):\$\{?PATH\}?$/u;

const unquoted = (source: string): string => {
  const quote = source.at(-1);

  return (quote === '"' || quote === "'") && source.includes(`=${quote}`)
    ? source.replace(`=${quote}`, '=').slice(0, -1)
    : source;
};

const isToolDirectoryPath = (word: ShellWord): boolean =>
  TOOL_DIRECTORY_PATH.test(unquoted(word.source));

// An assignment the command makes (a nonzero source range). The default `HOME`
// binding sits at offset 0, and a binding that only became dynamic when
// branches joined keeps that default range.
const isAssignment = (word: ShellWord): boolean => word.range.end !== 0;

// Whether a `PATH` or `HOME` binding makes this invocation unsafe.
const locationVariableUnsafe = (
  name: 'PATH' | 'HOME',
  word: ShellWord,
  context: LocationContext,
): boolean => {
  if (!isAssignment(word) || ignoresLocation(context)) {
    return false;
  }

  const inline =
    context.invocationStart === undefined || word.range.start >= context.invocationStart;

  return inline || name === 'HOME' || !isToolDirectoryPath(word);
};

export type { LocationContext };

export { locationVariableUnsafe };
