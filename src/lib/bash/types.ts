import type { ExecutionCarrierAlias } from './config';
import type { StartupState } from './startup';

interface SourceRange {
  readonly start: number;
  readonly end: number;
}

type ShellWordKind = 'literal' | 'dynamic' | 'trusted-temp-path' | 'background-pid';

interface BashAnalysisOptions {
  readonly home?: string;
  readonly cwd: string | null;
  readonly executionCarrierAliases?: readonly ExecutionCarrierAlias[];
  readonly positionalArguments?: readonly string[];
  /** Overrides the hook process `TMPDIR`; used only when it names a temporary directory. */
  readonly tmpdir?: string;
}

interface ShellWord {
  /** Raw shell source for this word. */
  readonly source: string;
  /** Dequoted policy value. Dynamic values use a fail-closed sentinel. */
  readonly value: string;
  readonly kind: ShellWordKind;
  readonly range: SourceRange;
  readonly quoted: boolean;
  readonly variable?: string;
  /** The binding came from the hook process environment, not from submitted shell source. */
  readonly inherited?: boolean;
  /**
   * Path text for a word whose only unknown part is one or more single path segments.
   * Each unknown segment is a SEGMENT_PLACEHOLDER; it never contains a slash.
   */
  readonly segmentTemplate?: string;
}

interface ShellRedirect {
  readonly cwd: string | null;
  /** Source bytes for a heredoc; never execute these bytes during inspection. */
  readonly heredoc?: { readonly content: string; readonly quoted: boolean };
  readonly op: '>' | '>>' | '<' | '<<' | '<<<' | '<>' | '>&' | '<&' | '&>' | '&>>';
  readonly target: ShellWord;
  readonly range: SourceRange;
}

interface PipelinePosition {
  readonly id: number;
  readonly index: number;
}

interface ShellInvocation {
  /** Submitted shell bindings visible at this invocation; unresolved values stay dynamic. */
  readonly bindings: ReadonlyMap<string, ShellWord>;
  readonly home?: string;
  readonly cwd: string | null;
  readonly startup: StartupState;
  readonly id: number;
  readonly head: string;
  readonly words: readonly ShellWord[];
  readonly tokens: readonly string[];
  readonly args: readonly string[];
  readonly flags: readonly string[];
  readonly redirects: readonly ShellRedirect[];
  readonly raw: string;
  readonly range: SourceRange;
  readonly pipeline: PipelinePosition | undefined;
  readonly synthetic: boolean;
}

type ShellDiagnosticKind =
  | 'parse-error'
  | 'dynamic-executable'
  | 'dynamic-shell-source'
  | 'eval'
  | 'function'
  | 'alias';

interface ShellDiagnostic {
  readonly kind: ShellDiagnosticKind;
  readonly message: string;
  readonly range: SourceRange;
}

interface ShellProgram {
  readonly environmentAssignments?: readonly string[];
  readonly source: string;
  readonly invocations: readonly ShellInvocation[];
  readonly redirects: readonly ShellRedirect[];
  readonly diagnostics: readonly ShellDiagnostic[];
  readonly hasBypass: boolean;
}

export type {
  BashAnalysisOptions,
  PipelinePosition,
  ShellDiagnostic,
  ShellDiagnosticKind,
  ShellInvocation,
  ShellProgram,
  ShellRedirect,
  ShellWord,
  ShellWordKind,
  SourceRange,
};

export type { ExecutionCarrierAlias, ExecutionCarrierKind } from './config';
