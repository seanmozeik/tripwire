// `tripwire stats`: summarise the decision log by decision and rule.

import { readFileSync } from 'node:fs';

import { Clock, Effect, Option, Schema } from 'effect';

import { loadConfigResult } from '../lib/config';
import { resolveLogPath } from '../lib/decision-log';

const UNIT_MS: Readonly<Record<string, number>> = {
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
};

const TOP_EXAMPLES = 5;
const SINCE_PATTERN = /^(?<amount>\d+)(?<unit>[smhdw])$/u;
const collator = new Intl.Collator('en');

const LogRecordSchema = Schema.Struct({
  ts: Schema.String,
  decision: Schema.String,
  rule: Schema.String,
  command: Schema.optional(Schema.String),
  path: Schema.optional(Schema.String),
});

type LogRecord = typeof LogRecordSchema.Type;

const decodeRecord = Schema.decodeUnknownOption(LogRecordSchema);

const parseSince = (text: string): number | null => {
  const groups = SINCE_PATTERN.exec(text.trim())?.groups;

  return groups === undefined
    ? null
    : Number(groups['amount']) * (UNIT_MS[groups['unit'] ?? ''] ?? 0);
};

const isMissing = (error: unknown): boolean =>
  error instanceof Error && 'code' in error && error.code === 'ENOENT';

const readLines = (file: string): string[] => {
  try {
    return readFileSync(file, 'utf8').split('\n');
  } catch (error) {
    if (isMissing(error)) {
      return [];
    }

    throw error;
  }
};

const parseLine = (line: string) => {
  try {
    return JSON.parse(line) as unknown;
  } catch {
    // A torn or foreign line is skipped.
    return null;
  }
};

const parseRecords = (lines: readonly string[], cutoff: number): LogRecord[] =>
  lines.flatMap((line) => {
    const record = line.length === 0 ? Option.none() : decodeRecord(parseLine(line));

    return Option.isSome(record) && Date.parse(record.value.ts) >= cutoff ? [record.value] : [];
  });

interface RuleSummary {
  readonly rule: string;
  readonly decision: string;
  readonly count: number;
  readonly examples: readonly { readonly text: string; readonly count: number }[];
}

interface Summary {
  readonly file: string;
  readonly since: string;
  readonly total: number;
  readonly byDecision: Readonly<Record<string, number>>;
  readonly rules: readonly RuleSummary[];
}

interface Group {
  readonly decision: string;
  readonly rule: string;
  readonly subjects: Map<string, number>;
  count: number;
}

const summarise = (records: readonly LogRecord[], file: string, since: string): Summary => {
  const byDecision: Record<string, number> = {};
  const groups = new Map<string, Group>();

  for (const record of records) {
    byDecision[record.decision] = (byDecision[record.decision] ?? 0) + 1;

    const key = `${record.decision}\u0000${record.rule}`;

    const group = groups.get(key) ?? {
      decision: record.decision,
      rule: record.rule,
      subjects: new Map<string, number>(),
      count: 0,
    };

    group.count += 1;

    const text = record.command ?? record.path;

    if (text !== undefined) {
      group.subjects.set(text, (group.subjects.get(text) ?? 0) + 1);
    }

    groups.set(key, group);
  }

  const rules = [...groups.values()]
    .toSorted((a, b) => b.count - a.count || collator.compare(a.rule, b.rule))
    .map((group) => ({
      rule: group.rule,
      decision: group.decision,
      count: group.count,
      examples: [...group.subjects.entries()]
        .toSorted((a, b) => b[1] - a[1] || collator.compare(a[0], b[0]))
        .slice(0, TOP_EXAMPLES)
        .map(([text, count]) => ({ text, count })),
    }));

  return { file, since, total: records.length, byDecision, rules };
};

const render = (summary: Summary): string => {
  const lines = [`Tripwire decisions since ${summary.since} (${summary.file})`, ''];

  if (summary.total === 0) {
    lines.push('No logged decisions.');

    return `${lines.join('\n')}\n`;
  }

  lines.push(`Total: ${summary.total}`);

  for (const [decision, count] of Object.entries(summary.byDecision).toSorted(
    (a, b) => b[1] - a[1],
  )) {
    lines.push(`  ${decision}: ${count}`);
  }

  lines.push('', 'By rule:');

  for (const rule of summary.rules) {
    lines.push(`  ${String(rule.count).padStart(5)}  ${rule.decision}  ${rule.rule}`);

    for (const example of rule.examples) {
      const text = example.text.replaceAll('\n', ' ').slice(0, 140);

      lines.push(`           ${example.count > 1 ? `${example.count}x ` : ''}${text}`);
    }
  }

  return `${lines.join('\n')}\n`;
};

const runStats = (options: {
  readonly since: string;
  readonly json: boolean;
  readonly file: string | undefined;
}): Effect.Effect<void> =>
  Effect.gen(function* statsEffect() {
    const windowMs = parseSince(options.since);

    if (windowMs === null) {
      process.stderr.write(`error: --since must look like 30m, 24h, 7d (got "${options.since}")\n`);
      process.exitCode = 2;

      return;
    }

    const load = yield* loadConfigResult();
    const file = options.file ?? resolveLogPath(load.ok ? load.config.log : undefined);
    const now = yield* Clock.currentTimeMillis;
    const records = parseRecords([...readLines(`${file}.1`), ...readLines(file)], now - windowMs);
    const summary = summarise(records, file, options.since);

    process.stdout.write(options.json ? `${JSON.stringify(summary, null, 2)}\n` : render(summary));
  });

export { parseRecords, parseSince, render, runStats, summarise };
