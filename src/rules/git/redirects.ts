import type { ShellRedirect } from '../../lib/bash';

// A redirect can write a file inside the repository, so a command that has one may change the
// state that a probe described. Reading input, duplicating a descriptor (`2>&1`) and writing to
// `/dev/null` change nothing.

const OUTPUT_OPERATORS: ReadonlySet<ShellRedirect['op']> = new Set(['>', '>>', '&>', '&>>', '<>']);

const redirectWritesFile = (redirect: ShellRedirect): boolean => {
  const target = redirect.target.kind === 'literal' ? redirect.target.value : null;

  if (redirect.op === '>&' || redirect.op === '<&') {
    return target === null || !/^(?:\d+|-)$/u.test(target);
  }

  if (OUTPUT_OPERATORS.has(redirect.op)) {
    return target !== '/dev/null';
  }

  return false;
};

export { redirectWritesFile };
