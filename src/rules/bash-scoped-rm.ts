import { lstatSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import {
  DYNAMIC_VALUE,
  hasVcsSegment,
  isSafePathTarget,
  isScopedWithinTree,
  safeScopesSummary,
  type ShellInvocation,
  type ShellProgram,
} from '../lib/bash';
import { resolveShellPath } from '../lib/bash/cwd';
import type { SafePathsConfig } from '../lib/config';
import { type Decision, allow, deny } from '../lib/decision';
import { resolveWritePath } from './path-protect';
import { inTempRoots } from './write-scope';
import {
  belowHazard,
  collectLinks,
  EMPTY_LINKS,
  throughAliases,
  type LinkContext,
} from './write/link-context';

interface Issue {
  readonly kind: 'rm' | 'find -delete';
  readonly targets: readonly string[];
}

interface Scope {
  readonly relative: readonly string[];
  readonly absolute: readonly string[];
  readonly home: string;
  readonly links: LinkContext;
}

// A temporary path below an archive, a copy tree, or an unknown link may lead out of /tmp, and a
// link made earlier in the program leads where its target says.
const escapesThroughLinks = (actual: string, seg: ShellInvocation, scope: Scope): boolean => {
  const { relative, absolute, home, links } = scope;

  return (
    (inTempRoots(actual) && belowHazard(actual, links)) ||
    throughAliases(actual, links).some(
      (aliased) =>
        !isSafePathTarget(aliased, [], absolute) &&
        !isScopedWithinTree(aliased, seg.cwd, relative, home),
    )
  );
};

const safeTarget = (target: string, seg: ShellInvocation, scope: Scope): boolean => {
  const { relative, absolute, home } = scope;

  if (
    seg.words.some(
      (word) => word.value === target && ['dynamic', 'background-pid'].includes(word.kind),
    )
  ) {
    return false;
  }

  if (target === '' || target.includes('\0') || target.includes(DYNAMIC_VALUE)) {
    return false;
  }

  const resolved = resolveShellPath(target, seg.cwd);

  if (resolved === null) {
    return false;
  }

  let actual = resolveWritePath(resolved);

  if (seg.head === 'rm' && !target.endsWith('/') && !/\/(?:\.|\.\.)$/u.test(target)) {
    try {
      if (lstatSync(resolved).isSymbolicLink()) {
        // Unlink the final link. Links in parent components still resolve.
        actual = path.join(resolveWritePath(path.dirname(resolved)), path.basename(resolved));
      }
    } catch {
      // Missing paths retain the normal resolved-path policy.
    }
  }

  if (escapesThroughLinks(actual, seg, scope)) {
    return false;
  }

  if (
    seg.cwd !== null &&
    !path.isAbsolute(target) &&
    !hasVcsSegment(resolveWritePath(seg.cwd)) &&
    isSafePathTarget(target, relative, [])
  ) {
    return isSafePathTarget(path.relative(resolveWritePath(seg.cwd), actual), relative, []);
  }

  if (isSafePathTarget(actual, [], absolute)) {
    return true;
  }

  return isScopedWithinTree(
    actual,
    seg.cwd === null ? null : resolveWritePath(seg.cwd),
    relative,
    home,
  );
};

const analyzeRm = (seg: ShellInvocation, scope: Scope): readonly string[] => {
  // `rm -- foo` ends flag parsing. Treat -- as flag-like and stop after it.
  let endOfFlags = false;
  const targets: string[] = [];

  for (const t of seg.tokens.slice(1)) {
    if (!endOfFlags && t === '--') {
      endOfFlags = true;
    } else if (endOfFlags || !t.startsWith('-') || t === '-') {
      targets.push(t);
    }
  }

  return targets.filter((t) => !safeTarget(t, seg, scope));
};

const analyzeFindDelete = (seg: ShellInvocation, scope: Scope): readonly string[] | null => {
  if (!seg.tokens.includes('-delete')) {
    return null;
  }

  const paths: string[] = [];

  for (const t of seg.tokens.slice(1)) {
    if (t.startsWith('-')) {
      break;
    }

    paths.push(t);
  }

  const checked = paths.length === 0 ? ['.'] : paths;

  return checked.filter((p) => !safeTarget(p, seg, scope));
};

// `home` is injectable for tests; the shell's own HOME is never trusted for this decision.
const bashScopedRm = (
  program: ShellProgram,
  config: SafePathsConfig,
  home: string = homedir(),
): Decision => {
  const issues: Issue[] = [];

  const scope: Scope = {
    relative: config.relative ?? [],
    absolute: config.absolute ?? [],
    home,
    links: program.invocations.length > 1 ? collectLinks(program) : EMPTY_LINKS,
  };

  for (const seg of program.invocations) {
    if (seg.head === 'rm') {
      const unsafe = analyzeRm(seg, scope);

      if (unsafe.length > 0) {
        issues.push({ kind: 'rm', targets: unsafe });
      }
    } else if (seg.head === 'find') {
      const unsafe = analyzeFindDelete(seg, scope);

      if (unsafe !== null && unsafe.length > 0) {
        issues.push({ kind: 'find -delete', targets: unsafe });
      }
    }
  }

  if (issues.length === 0) {
    return allow('bash-scoped-rm');
  }

  const extraRelative = config.relative ?? [];
  const extraAbsolute = config.absolute ?? [];

  const detail = issues
    .map((i) => `  • ${i.kind} on: ${i.targets.map((t) => JSON.stringify(t)).join(', ')}`)
    .join('\n');

  return deny(
    'destructive-outside-safe-paths',
    `Destructive deletion outside known-safe scopes is blocked. Use a recoverable deletion tool or limit the target to an ephemeral build, cache, state, or temporary directory:\n${safeScopesSummary(extraRelative, extraAbsolute)}\n\nFlagged targets:\n${detail}\n\nIf raw deletion is genuinely needed, append \` # tripwire-allow: <reason>\` to the command.`,
  );
};

export { bashScopedRm };
