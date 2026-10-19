import { homedir } from 'node:os';

import { resolvePhysicalPath } from '../../lib/path-physical';
import { homeDirectories } from '../sensitive-writes';
import { inDevTree } from '../write-scope';

// Scratch directories of the agent host. Settings, hooks and instructions under `~/.claude` stay
// protected by the sensitive-write rules; these two trees hold per-job and per-session files.
const AGENT_SCRATCH_DIRECTORIES = ['.claude/jobs', '.claude/projects'] as const;

/**
 * True when a patch directory is a project or worktree under `~/dev` outside repository
 * metadata, or an agent scratch directory. The path is physical.
 */
const patchRootAllowed = (target: string): boolean => {
  const homes = new Set([homedir(), ...homeDirectories()]);

  for (const home of homes) {
    const physicalHome = resolvePhysicalPath(home, null) ?? home;

    const scratch = AGENT_SCRATCH_DIRECTORIES.some((directory) =>
      [home, physicalHome].some((candidate) => target.startsWith(`${candidate}/${directory}/`)),
    );

    if (scratch || inDevTree(target, home)) {
      return true;
    }
  }

  return false;
};

export { patchRootAllowed };
