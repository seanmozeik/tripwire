import path from 'node:path';

import { explicitTargets } from '../evaluation/targets';
import { recordOperation, type OperationContext } from '../operations';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { valueString } from '../values';
import { isRepository } from './repository-read';

const optionsOf = (
  args: readonly Value[],
  keys: ReadonlySet<string>,
): ReadonlyMap<string, Value> => {
  const [input] = args;

  if (
    args.length !== 1 ||
    input?.kind !== 'object' ||
    input.opaque === true ||
    [...input.entries.keys()].some((key) => !keys.has(key))
  ) {
    return failInspection('Code Mode needs a known tool options object.');
  }

  return input.entries;
};

// Match exact host method names and option keys. Never infer effects from a
// prefix such as "read" or allow a request to select a remote environment.
const READ_OPTIONS = new Map<string, ReadonlySet<string>>([
  ['code-mode:tools.clock__curr_time', new Set<string>()],
  ['code-mode:tools.view_image', new Set(['path'])],
  ['code-mode:tools.mcp__t3_code__orchestrator_capabilities', new Set(['search'])],
  [
    'code-mode:tools.mcp__t3_code__t3_thread_read',
    new Set([
      'threadId',
      'view',
      'itemId',
      'limit',
      'textOffset',
      'maxCharsPerItem',
      'runLimit',
      'beforePosition',
      'afterPosition',
    ]),
  ],
  ['code-mode:tools.mcp__t3_code__t3_thread_search', new Set(['query', 'limit', 'projectId'])],
  [
    'code-mode:tools.mcp__t3_code__t3_thread_list',
    new Set([
      'allProjects',
      'cursor',
      'includeSubagents',
      'limit',
      'projectId',
      'settled',
      'snoozed',
      'statuses',
      'titleContains',
    ]),
  ],
  [
    'code-mode:tools.mcp__t3_code__pull_request_read',
    new Set(['repository', 'number', 'cursor', 'include', 'includeResolved']),
  ],
  [
    'code-mode:tools.mcp__codex_apps__github_get_commit_combined_status',
    new Set(['repo_full_name', 'commit_sha']),
  ],
]);

const repository = (value: Value | undefined): void => {
  const slug = valueString(value);

  if (!isRepository(slug)) {
    failInspection('A repository read needs a literal owner and repository name.');
  }
};

const pullRequest = (options: ReadonlyMap<string, Value>): void => {
  repository(options.get('repository'));
  const number = options.get('number');

  if (number?.kind !== 'number' || !Number.isSafeInteger(number.value) || number.value < 1) {
    failInspection('A pull request read needs a positive number.');
  }

  const include = options.get('include');

  if (
    include !== undefined &&
    (include.kind !== 'list' ||
      include.opaque === true ||
      !include.items.every(
        (item) =>
          item.kind === 'string' &&
          ['body', 'checks', 'threads', 'comments', 'diff'].includes(item.value),
      ))
  ) {
    failInspection('Unrecognized pull request fields.');
  }
};

const inspectReadTool = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): boolean => {
  const keys = READ_OPTIONS.get(name);

  if (keys === undefined) {
    return false;
  }

  const options = optionsOf(args, keys);

  if (name === 'code-mode:tools.view_image') {
    for (const target of explicitTargets(options.get('path'))) {
      if (!path.isAbsolute(target) || target.includes('\0')) {
        return failInspection('An image read needs an absolute file path.');
      }

      recordOperation(context, { kind: 'read', path: target, range: context.range });
    }
  } else if (name === 'code-mode:tools.mcp__t3_code__pull_request_read') {
    pullRequest(options);
  } else if (name === 'code-mode:tools.mcp__codex_apps__github_get_commit_combined_status') {
    repository(options.get('repo_full_name'));

    if (!/^(?:[a-f\d]{40}|[a-f\d]{64})$/iu.test(valueString(options.get('commit_sha')))) {
      failInspection('A commit status read needs a literal full commit ID.');
    }
  }

  return true;
};

export { optionsOf, inspectReadTool };
