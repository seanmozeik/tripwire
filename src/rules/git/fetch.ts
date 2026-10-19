import { type Decision, allow, ask, deny } from '../../lib/decision';
import { BUILT_IN_MERGE_STRATEGIES } from '../git-merge-options';
import { hasLongOption, hasShortOption, optionArguments } from './option-match';

// `git fetch` and `git pull` look read-only but can overwrite a local branch
// (`origin +main:main`), run a program (`--upload-pack`, an `ext::` remote), or
// write a file (`--output`). Only the ordinary forms pass: no refspec, a
// branch name, or a refspec that stores into `refs/remotes/` or `refs/tags/`.

// Options that consume the next word when written without `=`.
const VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '--depth',
  '--deepen',
  '--shallow-since',
  '--shallow-exclude',
  '--jobs',
  '-j',
  '--filter',
  '--server-option',
  '-o',
  '--negotiation-tip',
  '--recurse-submodules-default',
  '--submodule-prefix',
  '--strategy',
  '-s',
  '--strategy-option',
  '-X',
  '--cleanup',
  '--into-name',
]);

// Short options whose value may follow in the same cluster (`-Xours`, `-j4`).
const VALUE_LETTERS = 'sXjo';

const ALLOWED_DESTINATIONS = ['refs/remotes/', 'refs/tags/'] as const;

const positionalOperands = (args: readonly string[]): readonly string[] => {
  const operands: string[] = [];

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (argument === '--') {
      operands.push(...args.slice(index + 1));
      break;
    }

    if (VALUE_OPTIONS.has(argument)) {
      index += 1;
    } else if (!argument.startsWith('-') || argument === '-') {
      operands.push(argument);
    }
  }

  return operands;
};

// A forced update of a remote-tracking ref cannot overwrite a local branch or the work tree.
const forcesRemoteTracking = (refspec: string): boolean => {
  const destination = refspec.slice(refspec.lastIndexOf(':') + 1);

  return (
    refspec.includes(':') &&
    destination.startsWith('refs/remotes/') &&
    !destination.includes('..') &&
    refspec.startsWith('+') &&
    refspec.split('+').length === 2
  );
};

const refspecProblem = (refspec: string): string | null => {
  if (refspec.includes('+') && !forcesRemoteTracking(refspec)) {
    return `\`${refspec}\` forces the update`;
  }

  const colon = refspec.lastIndexOf(':');

  if (colon === -1) {
    return null;
  }

  const destination = refspec.slice(colon + 1);

  if (
    destination === '' ||
    ALLOWED_DESTINATIONS.some((namespace) => destination.startsWith(namespace))
  ) {
    return null;
  }

  return `\`${refspec}\` writes \`${destination}\`, which is not a remote-tracking ref`;
};

const fetchRefspecDenial = (subcommand: string, args: readonly string[]): Decision | null => {
  const options = optionArguments(args);
  const operands = positionalOperands(args);
  const refspecs = operands.slice(1);

  const advice = `Run \`git ${subcommand} <remote> <branch>\`, then \`git merge --ff-only <remote>/<branch>\` or \`git switch -c <name> FETCH_HEAD\` to use the result.`;

  if (hasLongOption(options, 'update-head-ok') || hasShortOption(options, 'u', VALUE_LETTERS)) {
    return deny(
      'git-fetch-update-head',
      `\`git ${subcommand} -u\` is \`--update-head-ok\`, which lets a fetch overwrite the checked-out branch; it does not set an upstream. Drop the flag. To set an upstream use \`git push -u <remote> <branch>\` or \`git branch --set-upstream-to=<remote>/<branch>\`. ${advice}`,
    );
  }

  for (const refspec of refspecs) {
    const problem = refspecProblem(refspec);

    if (problem !== null) {
      return deny(
        'git-fetch-refspec',
        `\`git ${subcommand}\` with a refspec that ${problem} can overwrite a local branch. ${advice}`,
      );
    }
  }

  const pruning =
    hasLongOption(options, 'prune', 'prune-tags') || hasShortOption(options, 'pP', VALUE_LETTERS);

  if (pruning && refspecs.length > 0) {
    return deny(
      'git-fetch-prune-refspec',
      `\`git ${subcommand} --prune\` with a refspec deletes every remote-tracking ref the refspec does not match. Prune without a refspec: \`git ${subcommand} --prune <remote>\`.`,
    );
  }

  const forcing = hasLongOption(options, 'force') || hasShortOption(options, 'f', VALUE_LETTERS);

  if (forcing && refspecs.length > 0) {
    return deny(
      'git-fetch-force-refspec',
      `\`git ${subcommand} --force\` with a refspec overwrites refs without a fast-forward check. ${advice}`,
    );
  }

  return null;
};

const strategyValues = (args: readonly string[]): readonly string[] => {
  const values: string[] = [];

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (argument === '-s' || argument === '--strategy') {
      values.push(args[index + 1] ?? '');
      index += 1;
    } else if (argument.startsWith('--strategy=')) {
      values.push(argument.slice('--strategy='.length));
    } else if (/^-s[^-=]/u.test(argument)) {
      values.push(argument.slice(2));
    }
  }

  return values;
};

const handleFetch = (args: readonly string[]): Decision =>
  fetchRefspecDenial('fetch', args) ?? allow('bash-git');

// A pull is a fetch followed by a merge or rebase of the current branch.
const handlePull = (args: readonly string[]): Decision => {
  const denial = fetchRefspecDenial('pull', args);

  if (denial !== null) {
    return denial;
  }

  const options = optionArguments(args);

  if (options.some((argument) => /^--rebase=(?:i|interactive)$/u.test(argument))) {
    return deny(
      'git-rebase-interactive',
      '`git pull --rebase=interactive` rewrites history interactively. Run `git fetch` and then `git merge --ff-only <remote>/<branch>`.',
    );
  }

  if (hasLongOption(options, 'edit')) {
    return deny(
      'git-merge-edit',
      '`git pull --edit` opens an editor for the merge message, which hangs a non-interactive agent. Use `--no-edit`.',
    );
  }

  const external = strategyValues(options).find(
    (strategy) => !BUILT_IN_MERGE_STRATEGIES.has(strategy),
  );

  if (external !== undefined) {
    return ask(
      'git-merge-strategy',
      `Merge strategy \`${external}\` is not built into Git, so Git runs an external \`git-merge-<strategy>\` program that Tripwire does not inspect. Use a built-in strategy such as \`ort\`, or confirm the program.`,
    );
  }

  return allow('bash-git');
};

export { handleFetch, handlePull };
