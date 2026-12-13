// A join may retain a complete, bounded set. Null includes any unseen location,
// so it must absorb the whole join, even if other branches have known paths.
type WorkingDirectory = string | readonly string[] | null;

interface DirectoryContext {
  readonly cwd: string | null;
  readonly cwdChoices?: readonly string[] | undefined;
}

const directoryContext = (state: WorkingDirectory): DirectoryContext =>
  state === null || typeof state === 'string'
    ? { cwd: state, cwdChoices: undefined }
    : { cwd: null, cwdChoices: state };

const joinedDirectories = (states: readonly WorkingDirectory[]): WorkingDirectory => {
  const directories = new Set<string>();

  for (const state of states) {
    if (state === null) {
      return null;
    }

    if (typeof state === 'string') {
      directories.add(state);
    } else {
      for (const directory of state) {
        directories.add(directory);
      }
    }

    if (directories.size > 16) {
      return null;
    }
  }

  return directories.size <= 1 ? (directories.values().next().value ?? null) : [...directories];
};

export { directoryContext, joinedDirectories };

export type { DirectoryContext, WorkingDirectory };
