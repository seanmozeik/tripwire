import type { ShellProgram } from '../../bash';
import { deny, type Decision } from '../../decision';
import { InlineReads } from './read-only';

const programKey = (command: string, cwd: string | null): string =>
  `${cwd === null ? '?' : `!${cwd}`}\0${command}`;

// Each root event owns one budget. Duplicate operations in loops and nested
// scripts can share a verdict only under the same policy and working directory.
class NestedCommands {
  readonly reads = new InlineReads();
  readonly #verdicts = new Map<string, Decision>();
  readonly #programs = new Map<string, ShellProgram>();
  #preparedBytes = 0;
  #remaining = 256;
  #bytes = 1_048_576;

  // Shared between sibling startup checks and normal dispatch. Bound the
  // lookahead separately so a long list cannot force unlimited parsing.
  prepare(command: string, cwd: string | null, parse: () => ShellProgram): ShellProgram | null {
    const key = programKey(command, cwd);
    const existing = this.#programs.get(key);

    if (existing !== undefined) {
      return existing;
    }

    if (
      this.#programs.size >= 256 ||
      this.#preparedBytes + key.length > 1_048_576 ||
      command.includes('\0') ||
      cwd?.includes('\0') === true
    ) {
      return null;
    }

    const program = parse();
    this.#preparedBytes += key.length;
    this.#programs.set(key, program);

    return program;
  }

  prepared(command: string, cwd: string | null): ShellProgram | undefined {
    return this.#programs.size === 0 ? undefined : this.#programs.get(programKey(command, cwd));
  }

  inspect(
    command: string,
    cwd: string | null,
    depth: number,
    writer: boolean,
    run: () => Decision,
  ): Decision {
    if (command.includes('\0') || cwd?.includes('\0') === true) {
      return deny('embedded-code', 'Nested commands cannot contain NUL bytes.');
    }

    const key = `${String(depth)}:${String(writer)}:${programKey(command, cwd)}`;
    const seen = this.#verdicts.get(key);

    if (seen !== undefined) {
      return seen;
    }

    this.#remaining -= 1;
    this.#bytes -= key.length;

    if (this.#remaining < 0 || this.#bytes < 0) {
      return deny('embedded-code', 'Nested command inspection exceeds its shared budget.');
    }

    const result = run();
    this.#verdicts.set(key, result);

    return result;
  }
}

export { NestedCommands };
