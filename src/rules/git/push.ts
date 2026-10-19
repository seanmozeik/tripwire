import { type Decision, allow, ask, deny } from '../../lib/decision';
import { currentBranchRef, out, shortBranch, type Probe } from '../../lib/git-state';
import { type HandlerCtx, getProtectedBranches, repoDirOf } from './context';

// `git push` reaches a protected branch through many spellings: `+main`,
// `HEAD`, `--all`, `refs/heads/*`, or no argument at all while the protected
// branch is checked out. This module resolves each spelling to branch names
// and compares them with the protected list. A `+` refspec rewrites a remote
// branch, so it passes only for a branch that no remote-tracking ref knows.

interface PushArguments {
  readonly force: boolean;
  readonly shortDelete: boolean;
  readonly longDelete: boolean;
  readonly mirror: boolean;
  readonly all: boolean;
  readonly tags: boolean;
  readonly remote: string | null;
  readonly refspecs: readonly string[];
}

const LONG_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '--receive-pack',
  '--exec',
  '--push-option',
  '--repo',
]);

type Flag = 'force' | 'longDelete' | 'mirror' | 'all' | 'tags';

const FLAG_BY_OPTION: ReadonlyMap<string, Flag> = new Map<string, Flag>([
  ['--force', 'force'],
  ['--force-with-lease', 'force'],
  ['--force-if-includes', 'force'],
  ['--delete', 'longDelete'],
  ['--mirror', 'mirror'],
  ['--all', 'all'],
  ['--branches', 'all'],
  ['--tags', 'tags'],
]);

// How many words a push option consumes after its own word.
const valueWords = (argument: string): number => (argument.includes('=') ? 0 : 1);

const parsePush = (args: readonly string[]): PushArguments => {
  const positional: string[] = [];
  const flags = new Set<Flag>();
  let shortDelete = false;
  let repo: string | null = null;

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';
    const name = argument.split('=')[0] ?? '';
    const flag = FLAG_BY_OPTION.get(name);

    if (argument === '--') {
      positional.push(...args.slice(index + 1));
      break;
    }

    if (flag !== undefined) {
      flags.add(flag);
    } else if (LONG_VALUE_OPTIONS.has(name)) {
      repo = name === '--repo' ? (argument.split('=')[1] ?? args[index + 1] ?? '') : repo;
      index += valueWords(argument);
    } else if (argument.startsWith('--') || argument === '-') {
      // Another long option carries no value or an attached one.
    } else if (argument.startsWith('-')) {
      const letters = argument.slice(1);

      shortDelete ||= letters.includes('d');

      if (letters.includes('f')) {
        flags.add('force');
      }

      index += letters.endsWith('o') ? 1 : 0;
    } else {
      positional.push(argument);
    }
  }

  return {
    force: flags.has('force'),
    longDelete: flags.has('longDelete'),
    mirror: flags.has('mirror'),
    all: flags.has('all'),
    tags: flags.has('tags'),
    shortDelete,
    remote: repo ?? positional[0] ?? null,
    refspecs: repo === null ? positional.slice(1) : positional,
  };
};

const globPattern = (glob: string): RegExp =>
  new RegExp(
    `^${glob
      .split('')
      .map((character) => {
        if (character === '*') {
          return '.*';
        }

        return character === '?'
          ? '.'
          : character.replaceAll(/[.+^${}()|[\]\\]/gu, String.raw`\$&`);
      })
      .join('')}$`,
    'u',
  );

const shortName = (ref: string): string => ref.replace(/^refs\/heads\//u, '');

// The protected branch a destination names, directly or through a glob.
const protectedMatch = (destination: string, protectedNames: readonly string[]): string | null => {
  const wild = /[*?[]/u.test(destination);
  const pattern = wild ? globPattern(destination) : null;

  return (
    protectedNames.find((name) =>
      pattern === null
        ? shortName(destination) === name
        : pattern.test(name) || pattern.test(`refs/heads/${name}`),
    ) ?? null
  );
};

const firstProtected = (
  destinations: readonly string[],
  protectedNames: readonly string[],
): string | null => {
  for (const destination of destinations) {
    const hit = protectedMatch(destination, protectedNames);

    if (hit !== null) {
      return hit;
    }
  }

  return null;
};

interface Refspec {
  readonly forced: boolean;
  readonly source: string;
  readonly destination: string | null;
  readonly deletes: boolean;
}

const parseRefspec = (text: string): Refspec => {
  const forced = text.startsWith('+');
  const body = forced ? text.slice(1) : text;
  const colon = body.indexOf(':');

  if (colon === -1 || body === ':') {
    return { forced, source: body, destination: body, deletes: false };
  }

  const source = body.slice(0, colon);
  const destination = body.slice(colon + 1);

  return {
    forced,
    source,
    destination: destination === '' ? source : destination,
    deletes: source === '',
  };
};

// Branch names a plain `git push` would update, from the push configuration.
// Only repository configuration is visible to the probe.
const implicitDestinations = (
  probe: Probe,
  dir: string,
  remote: string | null,
  current: string | null,
): readonly string[] | null => {
  const configured = (key: string): string | null => {
    const result = probe(dir, ['config', '--get', key]);

    if (result === null) {
      return null;
    }

    return result.status === 0 ? result.stdout.trim() : '';
  };

  const mode = configured('push.default');
  const upstream = current === null ? '' : configured(`branch.${current}.merge`);

  const remoteName =
    remote ??
    (current === null ? null : configured(`branch.${current}.pushremote`)) ??
    configured('remote.pushdefault') ??
    (current === null ? null : configured(`branch.${current}.remote`)) ??
    'origin';

  const refspecs = out(probe, dir, [
    'config',
    '--get-all',
    `remote.${remoteName === '' ? 'origin' : remoteName}.push`,
  ]);

  if (mode === null || upstream === null) {
    return null;
  }

  const found = (refspecs ?? '')
    .split('\n')
    .filter((line) => line !== '')
    .flatMap((line) => parseRefspec(line).destination ?? []);

  if (found.length > 0) {
    return found;
  }

  if (mode === 'matching') {
    return ['*'];
  }

  if (mode === 'nothing') {
    return [];
  }

  if (mode === 'upstream' || mode === 'tracking') {
    return upstream === '' ? [] : [shortName(upstream)];
  }

  return current === null ? [] : [current];
};

const protectedDenial = (name: string): Decision =>
  deny(
    'git-push-protected',
    `Refusing to push directly to protected branch \`${name}\`. Open a PR instead: \`gh pr create\`.`,
  );

const FORCE_MESSAGE =
  'Force push is forbidden. If a branch needs to be reset upstream, surface the intent — there is almost always a non-force path.';

const remoteBranchExists = (probe: Probe, dir: string, branch: string): boolean | null => {
  const listing = out(probe, dir, ['for-each-ref', '--format=%(refname)', 'refs/remotes']);

  if (listing === null) {
    return null;
  }

  return listing
    .split('\n')
    .some(
      (ref) =>
        /^refs\/remotes\/[^/]+\//u.test(ref) &&
        ref.replace(/^refs\/remotes\/[^/]+\//u, '') === branch,
    );
};

// A `+` refspec may only create a remote branch that no remote-tracking ref
// lists. Anything else rewrites a branch that exists on a remote.
const plusRefspecDenial = (
  ctx: HandlerCtx,
  spec: Refspec,
  current: string | null,
): Decision | null => {
  const dir = repoDirOf(ctx);
  const raw = spec.destination ?? spec.source;
  const destination = raw === 'HEAD' && spec.destination === spec.source ? current : raw;

  const unproven = deny(
    'git-force-push',
    `A \`+\` refspec (\`+${raw}\`) forces the update. ${FORCE_MESSAGE} Tripwire allows \`+<new-branch>\` only for a branch that no remote-tracking ref lists.`,
  );

  if (
    dir === null ||
    destination === null ||
    /[*?[]/u.test(destination) ||
    (destination.startsWith('refs/') && !destination.startsWith('refs/heads/'))
  ) {
    return unproven;
  }

  return remoteBranchExists(ctx.state.probe, dir, shortName(destination)) === false
    ? null
    : unproven;
};

const deleteDecision = (
  parsed: PushArguments,
  specs: readonly Refspec[],
  protectedNames: readonly string[],
): Decision => {
  const names = specs.map((spec) => spec.destination ?? spec.source);
  const hit = firstProtected(names, protectedNames);

  if (hit !== null) {
    return protectedDenial(hit);
  }

  if (parsed.longDelete || specs.some((spec) => spec.deletes)) {
    return deny(
      'git-push-delete',
      'Refusing to delete a remote branch via push. If genuinely needed, surface the intent.',
    );
  }

  return ask(
    'git-push-delete',
    `\`git push -d ${names.join(' ')}\` deletes a branch on the remote. Confirm intent.`,
  );
};

const CANNOT_TELL = deny(
  'git-push-protected',
  'Tripwire cannot tell which branch this `git push` updates, and protected branches are configured. Name the branch: `git push -u <remote> <branch>`.',
);

// A push without a branch name updates whatever the push configuration picks.
const implicitDenial = (
  ctx: HandlerCtx,
  parsed: PushArguments,
  protectedNames: readonly string[],
): Decision | null => {
  const dir = repoDirOf(ctx);

  if (dir === null) {
    return CANNOT_TELL;
  }

  const { probe } = ctx.state;
  const current = shortBranch(currentBranchRef(probe, dir));
  const targets = implicitDestinations(probe, dir, parsed.remote, current);

  if (targets === null || (current === null && targets.length === 0)) {
    return CANNOT_TELL;
  }

  const hit = firstProtected(targets, protectedNames);

  return hit === null ? null : protectedDenial(hit);
};

// `--all` and a bare `:` push every local branch, protected ones included.
const everyBranchDenial = (ctx: HandlerCtx, protectedNames: readonly string[]): Decision | null => {
  const dir = repoDirOf(ctx);

  const listing =
    dir === null
      ? null
      : out(ctx.state.probe, dir, ['for-each-ref', '--format=%(refname:short)', 'refs/heads']);

  const local = listing === null ? null : new Set(listing.split('\n'));

  const hit = local === null ? protectedNames[0] : protectedNames.find((name) => local.has(name));

  return hit === undefined
    ? null
    : deny(
        'git-push-protected',
        `\`git push --all\` pushes every local branch, including protected branch \`${hit}\`. Push the branch by name.`,
      );
};

const refspecDenial = (
  ctx: HandlerCtx,
  spec: Refspec,
  current: string | null,
  protectedNames: readonly string[],
): Decision | null => {
  const destination = spec.destination === 'HEAD' ? current : spec.destination;

  if (destination === null && protectedNames.length > 0) {
    return CANNOT_TELL;
  }

  const hit = destination === null ? null : protectedMatch(destination, protectedNames);

  if (hit !== null) {
    return protectedDenial(hit);
  }

  return spec.forced ? plusRefspecDenial(ctx, spec, current) : null;
};

const evalPush = (ctx: HandlerCtx): Decision => {
  const parsed = parsePush(ctx.subArgs);
  const protectedNames = getProtectedBranches(ctx.config);
  const specs = parsed.refspecs.map(parseRefspec);

  if (parsed.force) {
    return deny('git-force-push', FORCE_MESSAGE);
  }

  if (parsed.mirror) {
    return deny(
      'git-push-delete',
      '`git push --mirror` overwrites and deletes remote refs. Refuse. Push the branch by name.',
    );
  }

  if (parsed.longDelete || parsed.shortDelete || specs.some((spec) => spec.deletes)) {
    return deleteDecision(parsed, specs, protectedNames);
  }

  const dir = repoDirOf(ctx);
  const current = dir === null ? null : shortBranch(currentBranchRef(ctx.state.probe, dir));

  for (const spec of specs) {
    const denial = refspecDenial(ctx, spec, current, protectedNames);

    if (denial !== null) {
      return denial;
    }
  }

  if (protectedNames.length === 0) {
    return allow('bash-git');
  }

  const everything = parsed.all || specs.some((spec) => spec.destination === ':');

  if (everything) {
    return everyBranchDenial(ctx, protectedNames) ?? allow('bash-git');
  }

  const implicit = specs.length === 0 && !parsed.tags;

  return (implicit ? implicitDenial(ctx, parsed, protectedNames) : null) ?? allow('bash-git');
};

export { evalPush, parsePush, protectedMatch };
