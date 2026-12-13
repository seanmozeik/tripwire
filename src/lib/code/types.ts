import type { SyntaxNode } from '@lezer/common';

import type { BaseClassContract } from './class-contracts';
import type { Scope } from './scope';

type CodeLanguage = 'python' | 'javascript' | 'typescript';

interface CodeRange {
  readonly start: number;
  readonly end: number;
}

type CodeEffect =
  | {
      readonly kind: 'read' | 'write' | 'delete' | 'truncate' | 'json-module' | 'local-module';
      readonly path: string;
      readonly range: CodeRange;
      /** Existence and stat checks inspect no content or directory names. */
      readonly metadata?: true;
      readonly patch?: { readonly added: string; readonly update: boolean };
      /** A directory listing or glob: the names it returns can reveal credential files. */
      readonly listing?: {
        readonly recursive: boolean;
        readonly includeHidden?: true;
        readonly pattern?: string | undefined;
        readonly snapshot?: true;
      };
    }
  | {
      /** A bare `require` specifier for package JSON, resolved from the interpreter cwd. */
      readonly kind: 'json-package';
      readonly specifier: string;
      readonly range: CodeRange;
    }
  | {
      readonly kind: 'transfer';
      readonly command: 'mv' | 'cp' | 'ln';
      readonly sources: readonly string[];
      readonly destination: string;
      readonly range: CodeRange;
    }
  | {
      readonly kind: 'shell';
      readonly command: string;
      readonly range: CodeRange;
      readonly group: number;
    }
  | {
      readonly kind: 'process';
      /** Alternatives from one submission share a group, including different working directories. */
      readonly group: number;
      readonly stdin?: string;
      readonly argv: readonly string[];
      readonly mutations: readonly string[] | null;
      readonly range: CodeRange;
    };

type CodeOperation = CodeEffect & {
  /** An unknown directory requires absolute paths or a proven directory-independent read. */
  readonly cwd: string | null;
};

interface CodeReport {
  readonly location?: { readonly line: number; readonly column: number };
  readonly operations: readonly CodeOperation[];
  /** Any gap blocks authorization, including parser recovery and budget exhaustion. */
  readonly gap: string | null;
}

interface ClosureParameter {
  readonly name: string;
  readonly fallback?: Value;
  readonly initializer?: SyntaxNode;
  readonly pattern?: SyntaxNode;
  readonly keywordOnly?: boolean;
  readonly rest?: 'positional' | 'keywords';
}

type Value =
  | {
      readonly kind: 'class';
      readonly contract?: BaseClassContract;
      readonly methods: ReadonlyMap<string, Value>;
    }
  | {
      readonly kind: 'instance';
      readonly contract?: BaseClassContract;
      readonly methods: ReadonlyMap<string, Value>;
      readonly entries: Map<string, Value>;
    }
  | {
      readonly kind: 'contract-method';
      readonly receiver: Extract<Value, { kind: 'instance' }>;
      readonly name: string;
    }
  | {
      readonly kind: 'python-accessor';
      readonly operation: string;
      readonly arguments: readonly Value[];
      readonly keywords: ReadonlyMap<string, Value>;
    }
  | { readonly kind: 'bound-method'; readonly fn: Value; readonly receiver: Value }
  | {
      readonly kind: 'builtin';
      readonly name: string;
      readonly collection?: Extract<Value, { kind: 'list' }>;
    }
  | {
      readonly kind: 'closure';
      readonly asynchronous?: true;
      readonly deferredPython?: true;
      readonly scope: Scope;
      readonly parameters: readonly ClosureParameter[];
      readonly body: SyntaxNode;
      readonly expression: boolean;
    }
  | {
      readonly kind: 'closure-set';
      readonly functions: readonly Extract<Value, { kind: 'closure' }>[];
    }
  | { readonly kind: 'file-set'; readonly files: readonly Extract<Value, { kind: 'file' }>[] }
  | { readonly kind: 'string-set'; readonly values: readonly string[] }
  | { readonly kind: 'promise'; readonly result: Value; readonly rejection?: Value }
  | { readonly kind: 'promise-settler'; readonly values: Value[]; active: boolean }
  | { readonly kind: 'environment' }
  | { readonly kind: 'opaque-path' }
  | { readonly kind: 'image'; readonly path: string }
  | { readonly kind: 'directory-entry'; readonly filename?: string; readonly entryPath?: string }
  | { readonly kind: 'counter' }
  | { readonly kind: 'infinite'; readonly item: Value }
  | { readonly kind: 'hash' }
  | { readonly kind: 'bun-file'; readonly path: string }
  | {
      readonly kind: 'data';
      /** A selection still points to the original objects. Incomplete selections
       * also include other, unresolved values and cannot authorize a command. */
      readonly containers?: readonly Extract<Value, { kind: 'object' | 'list' }>[];
      readonly incomplete?: true;
    }
  | { readonly kind: 'text' }
  | { readonly kind: 'bytes'; readonly value?: string }
  | {
      readonly kind: 'string';
      readonly value: string;
      readonly targetChoices?: readonly string[] | null;
    }
  | { readonly kind: 'boolean'; readonly value: boolean }
  | { readonly kind: 'number'; readonly value: number }
  | { readonly kind: 'symbol'; readonly name: string }
  | {
      readonly kind: 'path';
      readonly path: string;
      readonly targetChoices?: readonly string[] | null;
    }
  | { readonly kind: 'file'; readonly path: string; readonly binary?: true }
  | { readonly kind: 'path-set'; readonly paths: readonly string[] }
  | { readonly kind: 'archive'; readonly path: string; readonly format?: 'tar' }
  | { readonly kind: 'method'; readonly receiver: Value; readonly name: string }
  | {
      readonly kind: 'list';
      opaque?: boolean;
      readonly unordered?: true;
      readonly directoryStream?: true;
      readonly items: readonly Value[];
    }
  | { readonly kind: 'sequence'; readonly item: Value }
  | {
      readonly kind: 'dictionary-view';
      readonly receiver: Extract<Value, { kind: 'object' | 'data' }>;
      readonly mode: 'keys' | 'values' | 'items';
    }
  | { readonly kind: 'object'; opaque?: boolean; readonly entries: ReadonlyMap<string, Value> }
  | { readonly kind: 'unknown' };

export type {
  ClosureParameter,
  CodeLanguage,
  CodeEffect,
  CodeOperation,
  CodeRange,
  CodeReport,
  Value,
};
