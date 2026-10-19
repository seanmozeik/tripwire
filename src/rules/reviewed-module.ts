import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';

import type { ReviewedModule } from '../lib/config';

type ReviewedModuleVerdict =
  | { readonly kind: 'allow' }
  | { readonly kind: 'warn'; readonly message: string }
  | { readonly kind: 'deny'; readonly message: string };

const denyModule = (message: string): ReviewedModuleVerdict => ({ kind: 'deny', message });

const isSymlink = (file: string): boolean => lstatSync(file).isSymbolicLink();

const sha256Of = (file: string): string =>
  createHash('sha256').update(readFileSync(file)).digest('hex');

// The system keeps these top-level names as links into /private.
const SYSTEM_LINKS = new Set(['/tmp', '/var', '/etc']);

// A linked directory in front of the module lets one `ln -sfn` swap the reviewed file for another.
const linkedParent = (target: string): string | null => {
  for (let current = path.dirname(path.resolve(target)); ; current = path.dirname(current)) {
    if (current === path.dirname(current)) {
      return null;
    }

    if (!SYSTEM_LINKS.has(current) && lstatSync(current).isSymbolicLink()) {
      return current;
    }
  }
};

interface Match {
  readonly pinned: string | null;
}

// An entry matches when it names the same real file as the import target. A symlink never
// matches, as the import path or as the listed entry, because retargeting a link replaces the
// reviewed bytes without touching the listed path.
const matchEntry = (entry: ReviewedModule, resolved: string): Match | null => {
  const entryPath = typeof entry === 'string' ? entry : entry.path;

  try {
    if (isSymlink(entryPath) || realpathSync(entryPath) !== resolved) {
      return null;
    }
  } catch {
    return null;
  }

  return { pinned: typeof entry === 'string' ? null : entry.sha256 };
};

const reviewedModuleVerdict = (
  target: string,
  reviewed: readonly ReviewedModule[],
  priorWriter: string | null,
): ReviewedModuleVerdict => {
  if (priorWriter !== null) {
    return denyModule(
      `Module ${JSON.stringify(target)} cannot be imported after ${priorWriter}, which can replace the reviewed file earlier in the same program. Run the import as its own command.`,
    );
  }

  try {
    if (isSymlink(target)) {
      return denyModule('Local module imports must not be symbolic links.');
    }

    const linked = linkedParent(target);

    if (linked !== null) {
      return denyModule(`Local module imports must not sit under a symbolic link (${linked}).`);
    }

    const resolved = realpathSync(target);

    if (!lstatSync(resolved).isFile()) {
      return denyModule('Local module imports must resolve to a regular file.');
    }

    const matches = reviewed.flatMap((entry) => matchEntry(entry, resolved) ?? []);

    if (matches.length === 0) {
      return denyModule(
        `Module ${JSON.stringify(target)} can execute code that was not inspected. List it in the inlineImports.reviewedModules config as { "path", "sha256" } to allow it.`,
      );
    }

    const digest = sha256Of(resolved);

    if (matches.some((match) => match.pinned === digest)) {
      return { kind: 'allow' };
    }

    if (matches.some((match) => match.pinned !== null)) {
      return denyModule(
        `Module ${JSON.stringify(target)} no longer matches the sha256 recorded in inlineImports.reviewedModules.`,
      );
    }

    return {
      kind: 'warn',
      message: `Module ${JSON.stringify(target)} is listed in inlineImports.reviewedModules by path only, so a replaced file would still load. Pin it with { "path", "sha256": "${digest}" } after review.`,
    };
  } catch {
    return denyModule('Local module import target could not be verified.');
  }
};

export { reviewedModuleVerdict, type ReviewedModuleVerdict };
