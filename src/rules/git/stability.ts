// Programs that run one other command and change nothing themselves. The command they run is a
// separate invocation, and the rules judge it on its own.
const PASS_THROUGH_WRAPPERS: ReadonlySet<string> = new Set([
  'nice',
  'ionice',
  'nohup',
  'time',
  'command',
  'builtin',
  'env',
  'setsid',
  'stdbuf',
  'chronic',
  'gtime',
  'gnice',
  'gstdbuf',
  'taskset',
  'arch',
]);

// Staging and file changes cannot move HEAD, a branch, or a remote-tracking ref, so a check that
// reads only those refs stays valid after them.
const REF_NEUTRAL_GIT: ReadonlySet<string> = new Set(['add', 'mv', 'rm', 'apply', 'restore']);

export { PASS_THROUGH_WRAPPERS, REF_NEUTRAL_GIT };
