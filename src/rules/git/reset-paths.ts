import { commitOf, isSafeRevision } from '../../lib/git-state';
import { isPathLike } from './checkout';
import { type HandlerCtx, repoDirOf } from './context';

// `git reset [<tree>] [--] <paths>` copies index entries from the tree (HEAD by default). It never
// moves HEAD and never touches the working tree, so it only unstages. A bare `git reset <rev>`
// moves HEAD and stays a question.

const RESET_PATH_FLAG = /^(?:-q|--quiet|--mixed|--refresh|--no-refresh|-N|--intent-to-add)$/u;

const flagsOnlyUnstage = (args: readonly string[]): boolean =>
  args.filter((argument) => argument.startsWith('-')).every((flag) => RESET_PATH_FLAG.test(flag));

const resetOnlyUnstages = (ctx: HandlerCtx): boolean => {
  const { subArgs } = ctx;
  const separator = subArgs.indexOf('--');

  if (separator !== -1) {
    const before = subArgs.slice(0, separator);
    const operands = before.filter((argument) => !argument.startsWith('-'));

    return (
      flagsOnlyUnstage(before) &&
      subArgs.length > separator + 1 &&
      operands.length <= 1 &&
      operands.every((operand) => isSafeRevision(operand))
    );
  }

  const dir = repoDirOf(ctx);
  const operands = subArgs.filter((argument) => !argument.startsWith('-'));
  const [first] = operands;

  if (dir === null || first === undefined || !flagsOnlyUnstage(subArgs)) {
    return false;
  }

  const firstIsRevision =
    isSafeRevision(first) &&
    commitOf(ctx.state.probe, dir, first) !== null &&
    !isPathLike(ctx, dir, first);

  const paths = firstIsRevision ? operands.slice(1) : operands;

  return paths.length > 0 && paths.every((file) => isPathLike(ctx, dir, file));
};

export { resetOnlyUnstages };
