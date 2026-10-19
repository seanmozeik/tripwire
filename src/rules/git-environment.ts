import type { ShellWord } from '../lib/bash';

// Settings that name a program, a path, or an output file let a Git command run
// attacker-chosen code or write arbitrary files. A state-aware allow is only
// sound when the command carries none of them, so the checks below are strict:
// a small set of harmless `-c` keys passes and every other key fails.

interface InvocationEnvironment {
  readonly bindings: ReadonlyMap<string, ShellWord>;
  readonly configOverrides: ReadonlyMap<string, string | null>;
}

const HOSTILE_VARIABLE =
  /^(?:GIT_(?:EXEC_PATH|SSH\w*|EXTERNAL_DIFF|PAGER|ASKPASS|PROXY_COMMAND|TEMPLATE_DIR|TRACE\w*|CONFIG\w*|ALTERNATE_OBJECT_DIRECTORIES|DIFF_OPTS|CURL\w*|SSL\w*|REDIRECT_STDERR|PAGER_IN_USE)|SSH_ASKPASS|SSH_ASKPASS_REQUIRE|PAGER|LD_\w+|DYLD_\w+|BASH_ENV|ENV|XDG_CONFIG_HOME|SHELL)$/u;

const NEUTRAL_EDITOR_VALUES: ReadonlySet<string> = new Set(['true', ':']);

type ConfigValueCheck = (value: string) => boolean;

const anyValue: ConfigValueCheck = () => true;

// `-c` keys that cannot name a program or a path.
const HARMLESS_CONFIG: ReadonlyMap<string, ConfigValueCheck> = new Map([
  ['user.name', anyValue],
  ['user.email', anyValue],
  ['init.defaultbranch', anyValue],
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
