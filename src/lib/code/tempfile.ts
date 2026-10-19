import type { CallSignature } from './arguments';
import { TEMP_DIRECTORY } from './builtins';
import { data } from './data';
import { recordOperation, type OperationContext } from './operations';
import { failInspection } from './syntax';
import type { Value } from './types';

// Prefix and suffix are joined to the entry name with no separator check at runtime, so a
// slash or ".." would leave the temporary directory. Only a literal that cannot do that
// is accepted; anything computed is refused.
const affix = (value: Value): void => {
  if (
    value.kind !== 'string' ||
    value.value.length > 128 ||
    /[/\\\0]/u.test(value.value) ||
    value.value.includes('..')
  ) {
    return failInspection('Temporary names accept a literal prefix or suffix without separators.');
  }
};

// "dir" would pick another parent directory, so it is not accepted.
const tempOptions: CallSignature = { parameters: [], options: { prefix: affix, suffix: affix } };

const tempfileSignatures: Readonly<Record<string, CallSignature>> = {
  'tempfile.mkdtemp': tempOptions,
  'tempfile.mkstemp': tempOptions,
  'tempfile.TemporaryDirectory': tempOptions,
};

// Temporary entries live in the system temporary directory. The analyzer models
// that directory as one fixed path and sends the creation through the normal
// write policy, so every later use of the returned path is checked as a path
// inside it. The surrounding command policy rejects a shell-supplied TMPDIR.
const tempfileCall = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): Value | null => {
  if (!name.startsWith('tempfile.')) {
    return null;
  }

  if (name === 'tempfile.gettempdir' && args.length === 0) {
    return { kind: 'string', value: '/tmp' };
  }

  if (!['tempfile.mkdtemp', 'tempfile.mkstemp', 'tempfile.TemporaryDirectory'].includes(name)) {
    return failInspection(`Call ${JSON.stringify(name)} has uninspected effects.`);
  }

  if (args.length > 0) {
    return failInspection('Temporary entries accept only prefix and suffix names.');
  }

  recordOperation(context, { kind: 'write', path: TEMP_DIRECTORY, range: context.range });

  if (name === 'tempfile.mkdtemp') {
    return { kind: 'string', value: TEMP_DIRECTORY };
  }

  if (name === 'tempfile.mkstemp') {
    return { kind: 'list', items: [data, { kind: 'string', value: `${TEMP_DIRECTORY}/file` }] };
  }

  return { kind: 'builtin', name: 'temp-directory' };
};

export { tempfileCall, tempfileSignatures };
