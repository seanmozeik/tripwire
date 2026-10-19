import type { SecretScannerConfig } from '../lib/config';
import { type Decision, allow, deny, warn } from '../lib/decision';
import { extractResponseText } from '../lib/event';
import {
  HEAD_SCAN_BYTES,
  TAIL_SCAN_BYTES,
  scanAndRedact,
  type ScannerRunner,
  type ScanFailureCategory,
  type ScanSkipped,
} from '../lib/secrets';

// PostToolUse: scan whatever string content a tool returned (Bash stdout,
// Read content) for known secret patterns via betterleaks. If anything
// Fires, block the result (so the original output never reaches the
// Model) and surface a redacted version in the block reason — that lets
// The agent see what was returned without leaking the secret itself.

interface PostInput {
  readonly toolName: string;
  readonly response: unknown;
  readonly secretScanner: SecretScannerConfig;
  readonly scannerRunner?: ScannerRunner;
}

const scannerFailureMessage = (category: ScanFailureCategory): string => {
  const base =
    `Tripwire could not verify this tool output because the configured secret scanner failed ` +
    `(${category}). The original output was withheld. `;

  if (category === 'timeout') {
    return [
      base,
      'The scan ran past secretScanner.timeoutMs. Raise secretScanner.timeoutMs in ',
      '~/.config/tripwire/config.json (the default is 5000), or run the tool again with ',
      'smaller output.',
    ].join('');
  }

  return [
    base,
    'Install Betterleaks 1.5.0 or later, check secretScanner.executable, ',
    'secretScanner.configPath and secretScanner.timeoutMs, then run the original tool again.',
  ].join('');
};

const mebibytes = (bytes: number): string => (bytes / (1024 * 1024)).toFixed(1);

const scannerSkippedMessage = (skipped: ScanSkipped): string =>
  `Tripwire did not scan this tool output for secrets. It is ${mebibytes(skipped.bytes)} MiB and ` +
  `the secret scan limit is ${mebibytes(skipped.limitBytes)} MiB. Treat the output as unchecked. ` +
  `Run the tool again with narrower output (head, grep, or a file path) before you rely on it.`;

const partialScanMessage = (unscannedBytes: number): string =>
  `Tripwire scanned only the first ${mebibytes(HEAD_SCAN_BYTES)} MiB and the last ` +
  `${mebibytes(TAIL_SCAN_BYTES)} MiB of this tool output. The ${mebibytes(unscannedBytes)} MiB ` +
  `between them were not scanned for secrets. Treat that part as unchecked. ` +
  `Run the tool again with narrower output (head, grep, or a file path) before you rely on it.`;

const postSecretScrub = (input: PostInput): Decision => {
  const text = extractResponseText(input.toolName, input.response);

  if (text.length === 0) {
    return allow('post-secret-scrub');
  }

  const result = scanAndRedact(text, input.secretScanner, input.scannerRunner);

  if (!result.ok) {
    return deny('secret-scanner-failed', scannerFailureMessage(result.category));
  }

  if ('skipped' in result) {
    return warn('secret-scanner-skipped', scannerSkippedMessage(result));
  }

  const unscannedBytes = result.unscannedBytes ?? 0;

  if (result.hits.length === 0) {
    return unscannedBytes > 0
      ? warn('secret-scanner-skipped', partialScanMessage(unscannedBytes))
      : allow('post-secret-scrub');
  }

  const summary = result.hits.map((hit) => `${hit.rule}×${hit.count}`).join(', ');

  return deny(
    'secrets-in-output',
    [
      `tripwire intercepted ${result.hits.length} secret pattern(s) in this tool's output (${summary}). The original output was withheld so the secret never enters the model context. A redacted form is below — work from this, do not re-run the same command in a way that re-fetches the underlying secret.`,
      ``,
      ...(unscannedBytes > 0 ? [partialScanMessage(unscannedBytes), ``] : []),
      `Redacted output:`,
      result.redacted.slice(0, 16_000) + (result.redacted.length > 16_000 ? '\n…[truncated]' : ''),
    ].join('\n'),
  );
};

export type { PostInput };

export { postSecretScrub };
