// Bash is parsed once into an AST-backed security model. Rules inspect the
// Normalized invocations and typed values in ShellProgram. They never reparse
// Quoted text or flatten Bash syntax into an alternate grammar.

import { homedir } from 'node:os';
import path from 'node:path';

import { isProjectCwd } from './project-cwd';
import { TEMPORARY_ROOTS } from './tmpdir';
import type { ShellProgram } from './types';
import { DYNAMIC_VALUE } from './values';

const SAFE_RELATIVE: readonly string[] = [
  'dist',
  'build',
  '_build',
  'out',
  'target',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.output',
  '.astro',
  '.angular',
  '.vite',
  '.parcel-cache',
  '.turbo',
  '.vercel',
  '.netlify',
  '.fly',
  '.wrangler',
  '.cloudflare',
  '.serverless',
  'coverage',
  '.nyc_output',
  '.cache',
  '.ruff_cache',
  '.mypy_cache',
  '.pytest_cache',
  '.ty_cache',
  '.tox',
  '__pycache__',
  '.venv',
  'venv',
  'node_modules',
  '.gradle',
  'DerivedData',
  '.bundle',
  '.cargo-target',
  'tmp',
  '.tmp',
  '.state',
  '.terraform',
  '.yarn/cache',
  '.yarn/install-state.gz',
  '.pnpm-store',
  '.bun',
];

const SAFE_ABSOLUTE: readonly string[] = TEMPORARY_ROOTS;

// Darwin keeps `/var/folders/<hash>/<hash>/{T,C,0}` per user. Only entries inside those three
// Directories are scratch space: the two hash levels and the directories themselves are not.
const FOLDERS_ROOTS: ReadonlySet<string> = new Set(['/var/folders', '/private/var/folders']);
const PER_USER_DIRECTORIES: ReadonlySet<string> = new Set(['T', 'C', '0']);

// Version-control metadata holds refs and hooks that git rules guard. Scope names never reach it.
const VCS_DIRECTORIES: ReadonlySet<string> = new Set(['.git', '.jj', '.hg', '.svn']);

const hasVcsSegment = (value: string): boolean =>
  value.split('/').some((segment) => VCS_DIRECTORIES.has(segment));

const insideBuiltinRoot = (target: string, root: string): boolean => {
  if (!target.startsWith(`${root}/`)) {
    return false;
  }

  if (!FOLDERS_ROOTS.has(root)) {
    return true;
  }

  const rest = target.slice(root.length + 1).split('/');

  return rest.length > 3 || (rest.length === 3 && !PER_USER_DIRECTORIES.has(rest[2] ?? ''));
};

const stripLeadingDotSlash = (value: string): string =>
  value.startsWith('./') ? value.slice(2) : value;

const isSafePathTarget = (
  raw: string,
  extraRelative: readonly string[] = [],
  extraAbsolute: readonly string[] = [],
): boolean => {
  if (raw === '' || raw === DYNAMIC_VALUE) {
    return false;
  }

  const target = stripLeadingDotSlash(raw);

  if (
    target === '..' ||
    target.startsWith('../') ||
    target.includes('/../') ||
    target.endsWith('/..')
  ) {
    return false;
  }

  // A temporary root itself, or a trailing `/.`, never counts: only what lives inside it.
  const absoluteTarget = target.startsWith('/')
    ? path.posix.normalize(target).replace(/(?<=.)\/$/u, '')
    : target;

  if (SAFE_ABSOLUTE.some((root) => insideBuiltinRoot(absoluteTarget, root))) {
    return true;
  }

  for (const absolute of extraAbsolute) {
    if (absoluteTarget === absolute || absoluteTarget.startsWith(`${absolute}/`)) {
      return true;
    }
  }

  for (const relative of [...SAFE_RELATIVE, ...extraRelative]) {
    if (target === relative || target.startsWith(`${relative}/`)) {
      return true;
    }
  }

  return false;
};

// A scope name at any depth counts, but only inside the project (cwd) or the
// Home development trees, and never as a direct child of a home-level tree root.
const isScopedWithinTree = (
  resolved: string,
  cwd: string | null,
  extraRelative: readonly string[] = [],
  home: string = homedir(),
): boolean => {
  const scopes = [...SAFE_RELATIVE, ...extraRelative];

  const within = (root: string, firstSegmentCounts: boolean): boolean => {
    const rel = path.relative(root, resolved);

    if (
      hasVcsSegment(root) ||
      rel === '' ||
      rel === '..' ||
      rel.startsWith('../') ||
      path.isAbsolute(rel)
    ) {
      return false;
    }

    const segments = rel.split('/');
    const start = firstSegmentCounts ? 0 : 1;

    return scopes.some((scope) => {
      const width = scope.split('/').length;

      for (let index = start; index + width <= segments.length; index += 1) {
        // A scope name inside repository metadata is not a build output.
        if (segments.slice(0, index).some((segment) => VCS_DIRECTORIES.has(segment))) {
          return false;
        }

        if (segments.slice(index, index + width).join('/') === scope) {
          return true;
        }
      }

      return false;
    });
  };

  // A project cwd carries a repository or manifest marker and is not a home or system directory.
  return (
    (isProjectCwd(cwd, home) && within(cwd, true)) ||
    within(path.join(home, 'dev'), false) ||
    within(path.join(home, 'Library', 'Developer'), false)
  );
};

const safeScopesSummary = (
  extraRelative: readonly string[] = [],
  extraAbsolute: readonly string[] = [],
): string => {
  const groups: Record<string, readonly string[]> = {
    'build outputs': ['dist', 'build', '_build', 'out', 'target'],
    'js framework outputs': [
      '.next',
      '.nuxt',
      '.svelte-kit',
      '.output',
      '.astro',
      '.angular',
      '.vite',
      '.parcel-cache',
      '.turbo',
      '.vercel',
      '.netlify',
      '.fly',
      '.wrangler',
      '.cloudflare',
      '.serverless',
    ],
    'tests / coverage': ['coverage', '.nyc_output'],
    caches: ['.cache', '.ruff_cache', '.mypy_cache', '.pytest_cache', '.ty_cache', '.tox'],
    'language / package': [
      '__pycache__',
      '.venv',
      'venv',
      'node_modules',
      '.gradle',
      'DerivedData',
      '.bundle',
      '.cargo-target',
    ],
    'tmp / state': ['tmp', '.tmp', '.state', ...SAFE_ABSOLUTE],
    iac: ['.terraform'],
    'bundler dev': ['.yarn/cache', '.yarn/install-state.gz', '.pnpm-store', '.bun'],
  };

  if (extraRelative.length > 0) {
    groups['custom relative'] = extraRelative;
  }

  if (extraAbsolute.length > 0) {
    groups['custom absolute'] = extraAbsolute;
  }

  return Object.entries(groups)
    .map(([name, values]) => `  ${name}: ${values.join(', ')}`)
    .join('\n');
};

const hasBypass = (program: ShellProgram): boolean => program.hasBypass;

export type {
  BashAnalysisOptions,
  ExecutionCarrierAlias,
  ExecutionCarrierKind,
  PipelinePosition,
  ShellDiagnostic,
  ShellDiagnosticKind,
  ShellInvocation,
  ShellProgram,
  ShellRedirect,
  ShellWord,
  ShellWordKind,
  ShellWordOrigin,
  SourceRange,
} from './types';

export { analyzeBash } from './analyze';

export { expandCandidates } from './candidate-expansion';

export { DYNAMIC_VALUE } from './values';

export { hasBypass, hasVcsSegment, isSafePathTarget, isScopedWithinTree, safeScopesSummary };
