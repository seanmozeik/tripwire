import { type Decision, allow, ask } from '../../lib/decision';
import { isLiteralPath, out, pathHasNoChange } from '../../lib/git-state';
import { type Handler, has, repoDirOf } from './context';

// `git rm` deletes tracked files from the working tree. A file that matches HEAD comes back with
// `git checkout HEAD -- <path>`, so removing it loses nothing. A modified file holds edits that
// no commit has, and a forced removal skips Git's own check for them.

const RM_FLAG = /^(?:-[rqn]+|--cached|--quiet|--dry-run|--ignore-unmatch)$/u;

const MAX_PATHS = 25;

const askRemoval = (): Decision =>
  ask(
    'git-rm',
    '`git rm <path>` removes from the index AND the working tree. Tripwire allows it for literal paths that are tracked and match HEAD, because `git checkout HEAD -- <path>` restores them. This one has a modified, untracked, forced, glob, or computed path. To untrack only, use `git rm --cached <path>`. To delete a file separately, use `trash` / `rip`. Confirm intent.',
  );

const handleRm: Handler = (ctx) => {
  const { subArgs } = ctx;

  if (has(subArgs, '--cached')) {
    return allow('bash-git');
  }

  const dir = repoDirOf(ctx);
  const separator = subArgs.indexOf('--');
  const before = separator === -1 ? subArgs : subArgs.slice(0, separator);
  const after = separator === -1 ? [] : subArgs.slice(separator + 1);
  const paths = [...before.filter((argument) => !argument.startsWith('-')), ...after];

  if (
    dir === null ||
    paths.length === 0 ||
    paths.length > MAX_PATHS ||
    !before.filter((argument) => argument.startsWith('-')).every((flag) => RM_FLAG.test(flag)) ||
    !paths.every(
      (file) => isLiteralPath(file) && file !== '.' && !/(?:^|\/)\.\.?(?:\/|$)/u.test(file),
    )
  ) {
    return askRemoval();
  }

  const { probe } = ctx.state;

  const recoverable = paths.every((file) => {
    const listing = out(probe, dir, ['--literal-pathspecs', 'ls-files', '--', file]);

    return listing !== null && listing !== '' && pathHasNoChange(probe, dir, file);
  });

  return recoverable ? allow('bash-git') : askRemoval();
};

export { handleRm };
