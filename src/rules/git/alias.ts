import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';

import { currentEnvironment } from '../../lib/environment';

// A name that is not a Git command is either a user alias or an external
// `git-<name>` program. Tripwire looks the name up with `git config --get`
// (no shell, scrubbed environment, one lookup per name and directory for each
// hook event) and classifies the expansion with the normal Git policy.

type AliasResult =
  | { readonly kind: 'alias'; readonly expansion: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'unknown' };

type AliasLookup = (directory: string, name: string) => AliasResult;

const LOOKUP_TIMEOUT_MS = 3000;
const SAFE_ALIAS_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]*$/u;

// Unlike the state probe, the lookup reads the user's global and system
// configuration, because aliases normally live there. `git config` runs no
// program, so repository and user configuration cannot execute code here.
const lookupEnvironment = (): Record<string, string> => {
  const ambient = currentEnvironment();

  const environment: Record<string, string> = {
    PATH: ambient['PATH'] ?? '/usr/bin:/bin',
    HOME: ambient['HOME'] ?? '/',
    LC_ALL: 'C',
    GIT_TERMINAL_PROMPT: '0',
  };

  const xdg = ambient['XDG_CONFIG_HOME'];

  if (xdg !== undefined) {
    environment['XDG_CONFIG_HOME'] = xdg;
  }

  return environment;
};

const createAliasLookup = (): AliasLookup => {
  const cache = new Map<string, AliasResult>();

  return (directory, name) => {
    const key = JSON.stringify([directory, name]);
    const cached = cache.get(key);

    if (cached !== undefined) {
      return cached;
    }

    let result: AliasResult = { kind: 'unknown' };

    try {
      if (SAFE_ALIAS_NAME.test(name) && path.isAbsolute(directory) && existsSync(directory)) {
        const run = spawnSync('git', ['config', '--get', `alias.${name}`], {
          cwd: directory,
          env: lookupEnvironment(),
          encoding: 'utf8',
          timeout: LOOKUP_TIMEOUT_MS,
          killSignal: 'SIGKILL',
          maxBuffer: 65_536,
          shell: false,
          stdio: ['ignore', 'pipe', 'ignore'],
        });

        if (run.error === undefined && run.status === 0) {
          result = { kind: 'alias', expansion: run.stdout.replace(/\n$/u, '') };
        } else if (run.error === undefined && run.status === 1) {
          result = { kind: 'none' };
        }
      }
    } catch {
      result = { kind: 'unknown' };
    }

    cache.set(key, result);

    return result;
  };
};

// Splits an alias expansion the way Git does for an alias that does not start
// with `!`: words separated by whitespace, with single quotes, double quotes
// and backslash escapes. Returns null for an unterminated quote or a trailing
// escape, so the caller can fail closed.
const splitAliasExpansion = (expansion: string): readonly string[] | null => {
  const words: string[] = [];
  let current = '';
  let started = false;
  let quote: string | null = null;

  for (let index = 0; index < expansion.length; index += 1) {
    const character = expansion[index] ?? '';

    if (quote !== null) {
      if (character === quote) {
        quote = null;
      } else if (character === '\\' && quote === '"') {
        index += 1;

        if (index >= expansion.length) {
          return null;
        }

        current += expansion[index] ?? '';
      } else {
        current += character;
      }
    } else if (character === "'" || character === '"') {
      quote = character;
      started = true;
    } else if (character === '\\') {
      index += 1;

      if (index >= expansion.length) {
        return null;
      }

      current += expansion[index] ?? '';
      started = true;
    } else if (/\s/u.test(character)) {
      if (started) {
        words.push(current);
        current = '';
        started = false;
      }
    } else {
      current += character;
      started = true;
    }
  }

  if (quote !== null) {
    return null;
  }

  if (started) {
    words.push(current);
  }

  return words;
};

export type { AliasLookup, AliasResult };

export { createAliasLookup, splitAliasExpansion };
