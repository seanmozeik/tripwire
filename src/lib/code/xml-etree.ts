import type { CallSignature } from './arguments';
import { requireData, text } from './data';
import { recordOperation, type OperationContext } from './operations';
import { failInspection } from './syntax';
import type { Value } from './types';
import { valueString } from './values';

const MODULE = 'xml.etree.ElementTree';

const inert = (value: Value): void => {
  requireData([value]);
};

const xmlSignatures: Readonly<Record<string, CallSignature>> = {
  [`${MODULE}.parse`]: { parameters: ['source'] },
  [`${MODULE}.fromstring`]: { parameters: ['text'] },
  [`${MODULE}.XML`]: { parameters: ['text'] },
  [`${MODULE}.tostring`]: {
    parameters: ['element'],
    options: {
      encoding: inert,
      method: inert,
      xml_declaration: inert,
      short_empty_elements: inert,
    },
  },
};

// The standard ElementTree parser reads one document. It does not load external
// entities or schemas, so parsing is a read of the named file plus inert data.
const xmlCall = (name: string, args: readonly Value[], context: OperationContext): Value | null => {
  if (!name.startsWith(`${MODULE}.`)) {
    return null;
  }

  const [source] = args;

  if (name === `${MODULE}.parse`) {
    if (args.length !== 1) {
      return failInspection('XML parsing needs one file path.');
    }

    // A file object was already checked where it was opened.
    if (source?.kind !== 'file') {
      recordOperation(context, { kind: 'read', path: valueString(source), range: context.range });
    }

    return { kind: 'builtin', name: 'xml-tree' };
  }

  if ([`${MODULE}.fromstring`, `${MODULE}.XML`].includes(name)) {
    requireData(args);

    if (args.length !== 1) {
      return failInspection('XML parsing needs one inert string.');
    }

    return { kind: 'builtin', name: 'xml-element' };
  }

  if (name === `${MODULE}.tostring`) {
    requireData(args);

    return text;
  }

  return failInspection(`Call ${JSON.stringify(name)} has uninspected effects.`);
};

export { xmlCall, xmlSignatures };
