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
  /** An exact zsh array binding. Never confuse its elements with scalar alternatives. */
  readonly arrayElements?: readonly ShellWord[];
  /**
   * Path text for a word whose only unknown part is one or more single path segments.
   * Each unknown segment is a SEGMENT_PLACEHOLDER; it never contains a slash.
   */
  readonly segmentTemplate?: string;
  /**
   * Every value a dynamic word can take when the analysis knows all of them: a variable that holds
   * one of several literals, or is still unset on a path that skipped its assignment. An empty
   * string stands for an unset variable. A binding carries the values of the variable, and a
   * word carries the values of the whole word. Rules must judge every value.
   */
  readonly candidates?: readonly string[];
  /** Each branch explicitly assigned a plain, nonempty scalar suitable for source interpolation. */
  readonly heredocCandidates?: true;
  /** Source text of each word that a loop variable iterates over. Only a loop binding has this. */
  readonly listSources?: readonly string[];
  /** The single variable inside a dynamic word, with the literal text around it. */
  readonly origin?: ShellWordOrigin;
}

interface ShellWordOrigin {
  readonly variable: string;
  readonly prefix: string;
  readonly suffix: string;
  readonly quoted: boolean;
  /** Source text of each word that the loop variable iterates over. */
  readonly listSources?: readonly string[];
}

interface ShellRedirect {
  /** Invocation sequence at the point where this redirection is applied. */
  readonly beforeInvocationId?: number;
  readonly background?: boolean;
  readonly pipeline?: PipelinePosition | undefined;
  readonly cwd: string | null;
  /** Source bytes for a heredoc; never execute these bytes during inspection. */
  readonly heredoc?: {
    readonly content: string;
    readonly quoted: boolean;
    /** Shell state at redirection, before any temporary command environment takes effect. */
    readonly bindings?: ReadonlyMap<string, ShellWord>;
  };
  readonly op: '>' | '>>' | '<' | '<<' | '<<<' | '<>' | '>&' | '<&' | '&>' | '&>>';
  readonly target: ShellWord;
  readonly range: SourceRange;
}

interface PipelinePosition {
  readonly id: number;
  readonly index: number;
}

interface ShellInvocation {
  /** Proven foreground order when comparing this command with later output redirects. */
  readonly sequential?: true;
  /** Its asynchronous shell statement can overlap later statements. */
  readonly background?: boolean;
  /** Submitted shell bindings visible at this invocation; unresolved values stay dynamic. */
  readonly bindings: ReadonlyMap<string, ShellWord>;
  readonly home?: string;
  readonly cwd: string | null;
  readonly cwdChoices?: readonly string[] | undefined;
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
  ShellWordOrigin,
  SourceRange,
};

export type { ExecutionCarrierAlias, ExecutionCarrierKind } from './config';
