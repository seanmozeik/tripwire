import { CodeInspectionError } from '../syntax';
import type { CodeOperation, CodeReport } from '../types';

// Keep diagnostics positional so a failing hook never prints the submitted source.
const failureReport = (
  source: string,
  cause: unknown,
  at: number | undefined,
  operations: readonly CodeOperation[],
): CodeReport => {
  const prefix = at === undefined ? '' : source.slice(0, at);

  return {
    ...(at !== undefined &&
      cause instanceof CodeInspectionError &&
      !cause.message.includes('syntax error at line') && {
        location: { line: prefix.split('\n').length, column: at - prefix.lastIndexOf('\n') },
      }),
    operations,
    gap:
      cause instanceof CodeInspectionError
        ? cause.message
        : 'Internal code inspector error; inline source could not be inspected.',
  };
};

export { failureReport };
