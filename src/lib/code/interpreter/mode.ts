import { checkedPatch } from '../../file-write-targets';
import { directoryContext } from '../../working-directories';
import { data, requireData } from '../data';
import { explicitTargets } from '../evaluation/targets';
import { resolveDirectories } from '../filesystem/directories';
import { recordOperation, type OperationContext } from '../operations';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { symbol, valueString } from '../values';
import { inspectReadTool, optionsOf } from './mode-reads';

const HELPERS = new Set([
  'text',
  'notify',
  'yield_control',
  'exit',
  'image',
  'audio',
  'generatedImage',
]);

const bindCodeMode = (scope: Map<string, Value>): void => {
  scope.set('ALL_TOOLS', data);

  for (const name of ['tools', 'store', 'load', 'eval', ...HELPERS]) {
    scope.set(name, symbol(`code-mode:${name}`));
  }
};

const EXEC_KEYS = new Set([
  'cmd',
  'workdir',
  'max_output_tokens',
  'yield_time_ms',
  'shell',
  'login',
  'tty',
  'justification',
  'prefix_rule',
  'sandbox_permissions',
]);

const POLL_KEYS = new Set(['session_id', 'chars', 'yield_time_ms', 'max_output_tokens']);
const SHELLS = new Set(['bash', 'zsh', 'sh', '/bin/bash', '/bin/zsh', '/bin/sh']);

const inspectExec = (args: readonly Value[], context: OperationContext): void => {
  const options = optionsOf(args, EXEC_KEYS);
  const cmd = options.get('cmd');
  const commands = explicitTargets(cmd);
  const group = context.operations.length;

  const child = options.has('workdir')
    ? { ...context, ...directoryContext(resolveDirectories(options.get('workdir'), context, true)) }
    : context;

  if (
    options.has('shell') &&
    !explicitTargets(options.get('shell')).every((shell) => SHELLS.has(shell))
  ) {
    return failInspection('Code Mode needs a supported shell.');
  }

  if (commands.length * (child.cwdChoices?.length ?? 1) > 32) {
    return failInspection('Too many combinations of Code Mode commands and working directories.');
  }

  for (const command of commands) {
    if (command.includes('\0') || command.length === 0 || command.length > 65_536) {
      return failInspection('Code Mode needs a bounded shell command.');
    }

    recordOperation(child, { kind: 'shell', group, command, range: context.range });
  }
};

const inspectPatch = (args: readonly Value[], context: OperationContext): void => {
  if (args.length !== 1) {
    return failInspection('Code Mode needs one complete patch.');
  }

  for (const source of explicitTargets(args[0])) {
    inspectPatchSource(source, context);
  }
};

const inspectPatchSource = (source: string, context: OperationContext): void => {
  const patch = checkedPatch(source);

  if (patch === null || patch.length === 0 || patch.length > 128) {
    return failInspection('Code Mode needs a complete, bounded patch.');
  }

  const { range } = context;

  for (const file of patch) {
    if (file.action === 'Delete') {
      recordOperation(context, { kind: 'delete', path: file.file, range });
    } else {
      if (file.moveTo !== undefined) {
        recordOperation(context, {
          kind: 'transfer',
          command: 'mv',
          sources: [file.file],
          destination: file.moveTo,
          range,
        });
      }

      recordOperation(context, {
        kind: 'write',
        path: file.moveTo ?? file.file,
        range,
        patch: { added: file.added.join('\n'), update: file.action === 'Update' },
      });
    }
  }
};

// The host owns each shell process. Tool results cannot supply executable values.
const codeModeCall = (name: string, args: readonly Value[], context: OperationContext): Value => {
  requireData(args);

  if (name === 'code-mode:tools.exec_command') {
    inspectExec(args, context);
  } else if (name === 'code-mode:tools.apply_patch') {
    inspectPatch(args, context);
  } else if (name === 'code-mode:tools.write_stdin') {
    const options = optionsOf(args, POLL_KEYS);

    if (
      !options.has('session_id') ||
      (options.has('chars') && valueString(options.get('chars')) !== '')
    ) {
      return failInspection('Input to an existing interactive session cannot be inspected.');
    }
  } else if (
    !HELPERS.has(name.slice('code-mode:'.length)) &&
    !inspectReadTool(name, args, context)
  ) {
    return failInspection('This Code Mode tool has no inspected effect model.');
  }

  return data;
};

export { bindCodeMode, codeModeCall };
