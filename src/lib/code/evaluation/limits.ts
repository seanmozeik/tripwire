import { requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { inspectionCpuUsage } from './cpu';

// Shared by every expression, nested source and callback within one program.
class EvaluationBudget {
  #steps = 0;
  #evaluatedBytes = 0;
  #started = inspectionCpuUsage();

  start(): void {
    this.#started = inspectionCpuUsage();
  }
  account(result: Value): Value {
    if ((result.kind === 'list' || result.kind === 'object') && result.opaque === true) {
      requireData([result]);

      // Positions are unknown after a write. The receiver itself is
      // still known, so later insertions can be tracked on that object.
      return { kind: 'data', containers: [result] };
    }

    const value = result;

    if (value.kind === 'string') {
      this.#evaluatedBytes += value.value.length;
    }

    if (value.kind === 'path' || value.kind === 'file') {
      this.#evaluatedBytes += value.path.length;
    }

    if (value.kind === 'string-set' || value.kind === 'path-set') {
      for (const candidate of value.kind === 'string-set' ? value.values : value.paths) {
        this.#evaluatedBytes += candidate.length;
      }
    }

    if (this.#evaluatedBytes > 1_048_576) {
      return failInspection('Code exceeds the resolved value budget.');
    }

    return value;
  }

  step(): void {
    this.#steps += 1;

    if (this.#steps % 32 === 0) {
      const elapsed = inspectionCpuUsage(this.#started);

      if (elapsed.user + elapsed.system > 200_000) {
        failInspection('Code exceeds the evaluation CPU-time budget.');
      }
    }

    if (this.#steps > 12_000) {
      failInspection('Code exceeds the evaluation step budget.');
    }
  }
}

export { EvaluationBudget };
