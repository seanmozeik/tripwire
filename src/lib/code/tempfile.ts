import type { CallSignature } from './arguments';
import { TEMP_DIRECTORY } from './builtins';
import { data, requireData } from './data';
import { recordOperation, type OperationContext } from './operations';
import { failInspection } from './syntax';
import type { Value } from './types';

const inert = (value: Value): void => {
  requireData([value]);
};

// "dir" would pick another parent directory, so it is not accepted. Prefix and
// suffix only name the created entry inside the temporary directory.
const tempOptions: CallSignature = { parameters: [], options: { prefix: inert, suffix: inert } };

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
