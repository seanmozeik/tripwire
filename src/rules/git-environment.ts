import type { ShellWord } from '../lib/bash';
import { type LocationContext, locationVariableUnsafe } from './git/path-home';

// Settings that name a program, a path, or an output file let a Git command run
// attacker-chosen code or write arbitrary files. A state-aware allow is only
// sound when the command carries none of them, so the checks below are strict:
// a small set of harmless `-c` keys passes and every other key fails.

interface InvocationEnvironment {
  readonly bindings: ReadonlyMap<string, ShellWord>;
  readonly configOverrides: ReadonlyMap<string, string | null>;
}

const HOSTILE_VARIABLE =
  /^(?:GIT_(?:EXEC_PATH|ALLOW_PROTOCOL|PROTOCOL_FROM_USER|SSH\w*|EXTERNAL_DIFF|PAGER|ASKPASS|PROXY_COMMAND|TEMPLATE_DIR|TRACE\w*|CONFIG\w*|ALTERNATE_OBJECT_DIRECTORIES|DIFF_OPTS|CURL\w*|SSL\w*|REDIRECT_STDERR|PAGER_IN_USE)|SSH_ASKPASS|SSH_ASKPASS_REQUIRE|PAGER|LD_\w+|DYLD_\w+|BASH_ENV|ENV|XDG_CONFIG_HOME|SHELL)$/u;

const NEUTRAL_EDITOR_VALUES: ReadonlySet<string> = new Set(['true', ':']);

type ConfigValueCheck = (value: string) => boolean;

const anyValue: ConfigValueCheck = () => true;

// Git reads renameLimit as a non-negative signed int. It never names a program or a file.
const renameLimitValue: ConfigValueCheck = (value) =>
  /^(?:0|[1-9]\d*)$/u.test(value) && Number(value) <= 2_147_483_647;

// `-c` keys that cannot name a program or a path.
const HARMLESS_CONFIG: ReadonlyMap<string, ConfigValueCheck> = new Map([
  ['user.name', anyValue],
  ['user.email', anyValue],
  ['init.defaultbranch', anyValue],
  ['merge.renamelimit', renameLimitValue],
  ['commit.gpgsign', (value) => value === 'false'],
  ['core.editor', (value) => NEUTRAL_EDITOR_VALUES.has(value)],
  ['sequence.editor', (value) => NEUTRAL_EDITOR_VALUES.has(value)],
]);

// PATH has no default binding. HOME and PWD carry a default binding at source
// offset 0, so only an assignment in the command (a nonzero range) overrides.
const overridesLocation = (word: ShellWord): boolean =>
  word.kind !== 'literal' || word.range.end !== 0;

const unsafeVariable = (bindings: ReadonlyMap<string, ShellWord>): string | null => {
  for (const [name, word] of bindings) {
    if (HOSTILE_VARIABLE.test(name)) {
      return name;
    }

    if ((name === 'PATH' || name === 'HOME') && overridesLocation(word)) {
      return name;
    }
  }

  return null;
};

const unsafeConfigKey = (configOverrides: ReadonlyMap<string, string | null>): string | null => {
  for (const [key, value] of configOverrides) {
    const check = HARMLESS_CONFIG.get(key);

    if (check === undefined || value === null || !check(value)) {
      return key;
    }
  }

  return null;
};

// Name of the first environment variable or `-c` key that makes a state-aware
// allow unsound, or null when the invocation carries none.
const unsafeInvocationSetting = (invocation: InvocationEnvironment): string | null =>
  unsafeVariable(invocation.bindings) ?? unsafeConfigKey(invocation.configOverrides);

export { NEUTRAL_EDITOR_VALUES, unsafeInvocationSetting };

// The checks above guard a state-aware allow, so they are strict. Every Git
// command, including `git status`, can still run a program named by a `-c`
// key or an environment variable (`core.fsmonitor`, `core.sshCommand`, an
// alias, `GIT_SSH_COMMAND`). The checks below are the gate for every
// invocation: they accept a wider set of keys that cannot name a program or a
// path, and reject everything else.

const BENIGN_CONFIG_KEY =
  /^(?:color\.[\w.-]+|advice\.[\w.-]+|core\.(?:editor|quotepath|autocrlf|safecrlf|filemode|abbrev|whitespace|precomposeunicode|untrackedcache|ignorecase|longpaths|eol|symlinks|commentchar|preloadindex)|diff\.(?:renames|algorithm|colormoved|colormovedws|noprefix|mnemonicprefix|context|interhunkcontext|renamelimit|wserrorhighlight)|log\.(?:date|abbrevcommit|decorate|follow|showroot)|pull\.(?:rebase|ff)|merge\.(?:ff|conflictstyle|renormalize|stat)|rebase\.(?:autosquash|autostash|updaterefs|stat)|push\.(?:default|autosetupremote|followtags)|status\.(?:short|branch|showuntrackedfiles|renames|aheadbehind|showstash)|sequence\.editor|branch\.sort|tag\.sort|column\.ui|gc\.auto|maintenance\.auto|commit\.(?:verbose|cleanup)|protocol\.version|fetch\.(?:prune|parallel|prunetags)|submodule\.recurse|user\.signingkey|help\.autocorrect)$/u;

// Keys that only matter when their value is neutral.
const NEUTRAL_VALUE_CONFIG: ReadonlyMap<string, ConfigValueCheck> = new Map<
  string,
  ConfigValueCheck
>([
  ['core.fsmonitor', (value) => value === 'false'],
  ['core.hookspath', (value) => value === '' || value === '/dev/null'],
  // Turns prompting off for a credential helper that is already configured. It names no program.
  ['credential.interactive', (value) => value === 'never'],
]);

const harmlessEverywhere = (key: string, value: string | null): boolean => {
  if (BENIGN_CONFIG_KEY.test(key)) {
    return true;
  }

  const check = HARMLESS_CONFIG.get(key) ?? NEUTRAL_VALUE_CONFIG.get(key);

  return check !== undefined && value !== null && check(value);
};

// Variables with a value that is plainly neutral for every command.
const NEUTRAL_VARIABLE_VALUES: readonly (readonly [RegExp, RegExp])[] = [
  [/^(?:GIT_PAGER|PAGER)$/u, /^(?:cat|true|:|)$/u],
  [/^GIT_TRACE\w*$/u, /^(?:[0-2]|true|false|yes|no|on|off)$/iu],
  [/^GIT_CURL_VERBOSE$/u, /^(?:[01]|true|false)$/iu],
  [/^GIT_CONFIG_NOSYSTEM$/u, /^(?:0|1|true|false)$/iu],
  [/^GIT_CONFIG_(?:GLOBAL|SYSTEM)$/u, /^\/dev\/null$/u],
];

const neutralVariable = (name: string, word: ShellWord): boolean =>
  word.kind === 'literal' &&
  NEUTRAL_VARIABLE_VALUES.some(([names, values]) => names.test(name) && values.test(word.value));

const unsafeAnyVariable = (
  bindings: ReadonlyMap<string, ShellWord>,
  context: LocationContext,
): string | null => {
  for (const [name, word] of bindings) {
    if (HOSTILE_VARIABLE.test(name) && !neutralVariable(name, word)) {
      return name;
    }

    if ((name === 'PATH' || name === 'HOME') && locationVariableUnsafe(name, word, context)) {
      return name;
    }
  }

  return null;
};

const unsafeAnyConfigKey = (configOverrides: ReadonlyMap<string, string | null>): string | null => {
  for (const [key, value] of configOverrides) {
    if (!harmlessEverywhere(key, value)) {
      return key;
    }
  }

  return null;
};

// Name of the first environment variable or `-c` key that could name a program
// for any Git command, or null.
const unsafeAnySetting = (
  invocation: InvocationEnvironment,
  context: LocationContext,
): string | null =>
  unsafeAnyVariable(invocation.bindings, context) ?? unsafeAnyConfigKey(invocation.configOverrides);

export { harmlessEverywhere, unsafeAnySetting };
