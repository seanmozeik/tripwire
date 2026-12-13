import type { SyntaxNode } from '@lezer/common';

import { commandDirectory } from '../command-directory';
import { directoryContext, type WorkingDirectory } from '../working-directories';
import { callArguments, type CallArguments } from './arguments';
import { bindPattern } from './bindings';
import { builtinExceptions, isBuiltinException } from './builtins';
import { resolveCall } from './calls';
import { defineClass, invokeContract } from './class-contracts';
import { inspectComprehension, comprehensionArguments } from './comprehensions';
import { arrayValue, objectValue, dictionaryValue } from './containers';
import {
  Flow,
  STATEMENT_FLOW,
  joinEvaluationStates,
  forgetLoopWrites,
  inspectBranches,
  inspectLoop,
  type ControlContext,
  type EvaluationSnapshot,
} from './control';
import { data, requireData, text as unknownText } from './data';
import { inspectDecorator } from './decorators';
import { deleteTargets } from './deletion';
import { accessMember } from './evaluation/access';
import { callbackExits } from './evaluation/callback-flow';
import { joinValues } from './evaluation/choices';
import { deferredChanges, forgetCaptures, stableValue, type Changes } from './evaluation/deferred';
import { ExceptionPaths, inspectJavascriptTry } from './evaluation/exceptions';
import { binaryValue, conditionalValue } from './evaluation/expressions';
import { EvaluationBudget } from './evaluation/limits';
import { invalidateMutable, mutateMember } from './evaluation/mutations';
import { parseParameters, effectfulDefault, bindClosureArguments } from './evaluation/parameters';
import { awaited, promise } from './evaluation/promises';
import { joinedData, possibleItem } from './evaluation/references';
import { failureReport } from './evaluation/report';
import { unaryExpression } from './evaluation/unary';
import { hoistVariables } from './evaluation/variable-scope';
import { javascriptImport, pythonImport } from './imports';
import { CellBindings } from './interpreter/cell';
import type { InspectionContext } from './interpreter/host-store';
import { bindCodeMode } from './interpreter/mode';
import { resolveImport, runtimeImport, type ModuleContext } from './interpreter/modules';
import { inspectNestedSource } from './interpreter/nested-source';
import type { PrepareCommand } from './interpreter/repository-read';
import { needsSubmissionChoices, submissionChoices } from './interpreter/submissions';
import { templateValue, taggedValue } from './literal-data';
import { literalNumber } from './literals/scalar';
import { namedMember } from './members';
import { inspectPythonAssignment } from './python/assignment';
import { inspectPythonTry } from './python/control';
import { formattedString } from './python/format';
import { declarePythonNames } from './python/globals';
import { lazyMapping } from './python/iterables';
import { isGenerator, LazyPython } from './python/lazy';
import { literalValue, continuedString } from './python/literals';
import { expressionResult, functionResult, appendYield } from './python/results';
import { streamArguments, withStreams } from './python/streams';
import { recursionKey, recursiveArguments } from './recursion';
import { validateListingSnapshots } from './resolved-paths';
import { checkResourceBounds } from './resource-bounds';
import { Scopes, Scope } from './scope';
import { children, failInspection, parseCode } from './syntax';
import { syntaxHandlers } from './syntax-handlers';
import type { ClosureParameter, CodeLanguage, CodeOperation, CodeReport, Value } from './types';
import { initialBindings, symbol, textValue, unknown } from './values';

const IGNORE = new Set(['Comment', 'LineComment', 'BlockComment', ';']);

interface AnalysisOptions extends InspectionContext {
  readonly prepareCommand?: PrepareCommand | undefined;
  readonly home?: string | null;
  readonly codeMode?: boolean;
  readonly isDataModule?: ModuleContext['isDataModule'];
}

class CodeAnalyzer {
  readonly operations: CodeOperation[] = [];
  #bindings: Scope;
  #functionScope: Scope;
  readonly #scopes = new Scopes();
  readonly #lazy = new LazyPython();
  #depth = 0;
  #iterations = 0;
  #flow: number = Flow.normal;
  #returns: Value[] = [];
  #yields: Value[] | undefined;
  #returnStates: EvaluationSnapshot[] = [];
  #source: string;
  readonly #cell: CellBindings | undefined;
  readonly #language: CodeLanguage;
  readonly #budget = new EvaluationBudget();
  readonly #exceptions = new ExceptionPaths();
  #nestedSources = 0;
  faultOffset: number | undefined;
  #nonlocals = new Set<string>();
  #globals = new Set<string>();
  readonly #module: Scope;
  readonly #pendingDefaults = new Map<SyntaxNode, Scope>();
  readonly #active = new Set<string>();
  // Active calls that a repeat call stopped at. Their body runs once more under joined state.
  readonly #recursed = new Set<string>();
  readonly #argv: Value;
  #cwd: WorkingDirectory;
  readonly #home: string | null;
  readonly #modules: ModuleContext;
  readonly #prepareCommand: PrepareCommand | undefined;
  #root: SyntaxNode | undefined;
  #changes: Changes | undefined;

  constructor(
    source: string,
    language: CodeLanguage,
    argv: readonly (string | null)[],
    cwd: string | null,
    options: AnalysisOptions,
  ) {
    this.#home = options.home ?? null;
    this.#prepareCommand = options.prepareCommand;
    // An event without interpreter argv does not prove that argv is empty.
    this.#argv =
      argv.length === 0
        ? data
        : {
            kind: 'list',
            items: argv.map((value) => (value === null ? unknownText : textValue(value))),
          };
    this.#source = source;
    this.#language = language;
    this.#bindings = this.#scopes.create(undefined, initialBindings(language, builtinExceptions));
    this.#module = this.#bindings;
    this.#functionScope = this.#module;

    if (options.codeMode === true && language === 'typescript') {
      this.#cell = new CellBindings(this.#module, options.codeModeStore);
      bindCodeMode(this.#bindings);
    }

    this.#cwd = commandDirectory(null, cwd);
    this.#modules = {
      language,
      cwd: this.#cwd,
      operations: this.operations,
      isDataModule: options.isDataModule,
    };
  }

  #text(node: SyntaxNode): string {
    return this.#source.slice(node.from, node.to);
  }

  inspect(root: SyntaxNode): void {
    this.#root = root;
    this.#budget.start();

    if (this.#language !== 'python') {
      hoistVariables(root, this.#bindings, this.#source);
    }

    for (const node of children(root)) {
      this.#statement(node);
    }

    // Unused defaults still receive the same inspection as unreachable branches.
    // They cannot change the bindings seen by reachable code.
    for (const [node, scope] of this.#pendingDefaults) {
      const before = this.#snapshot();
      this.#bindings = scope;
      this.#eval(node);
      this.#restore(before);
    }
  }

  #statement(node: SyntaxNode): void {
    if (node.from < (this.#root?.to ?? 0)) {
      this.faultOffset = node.from;
    }

    this.#budget.step();

    if (IGNORE.has(node.name)) {
      return;
    }

    if (
      this.#language === 'typescript' &&
      ['TypeAliasDeclaration', 'InterfaceDeclaration'].includes(node.name)
    ) {
      return;
    }

    const handler = this.#statementHandlers.get(node.name);

    if (handler === undefined) {
      return failInspection(`Unsupported executable syntax: ${node.name}.`);
    }

    const incoming = this.#flow;
    const unreachable = (incoming & Flow.normal) === 0 ? this.#snapshot() : null;
    this.#flow = Flow.normal;
    handler(
      node,
      children(node).filter((part) => !IGNORE.has(part.name)),
    );

    if (unreachable === null) {
      this.#flow |= incoming & ~Flow.normal;
    } else {
      // Inspect unreachable source as well, but it cannot change reachable bindings.
      this.#restore(unreachable);
    }
  }

  readonly #statementHandlers = syntaxHandlers<undefined>([
    [
      ['Body', 'Block', 'StatementGroup'],
      (node, parts) => {
        this.#block(node, parts);
      },
    ],
    [
      ['ExpressionStatement'],
      (_node, parts) => {
        for (const part of parts) {
          // A bare statement can be the printed result (`-p`), so the whole object must not appear.
          if (this.#eval(part).kind === 'environment') {
            failInspection('The whole environment object is not inspected. Read named variables.');
          }
        }
      },
    ],
    [
      ['AssignStatement', 'VariableDeclaration'],
      (_node, parts) => {
        this.#assign(parts);
      },
    ],
    [
      ['ImportStatement', 'ImportDeclaration'],
      (node, parts) => {
        const text = (part: SyntaxNode): string => this.#text(part);

        const bindings =
          node.name === 'ImportStatement'
            ? pythonImport(parts, text)
            : javascriptImport(
                parts,
                text,
                (specifier) => resolveImport(specifier, node, this.#modules),
                (value, member) => this.#property(value, member),
              );

        for (const [name, value] of bindings) {
          this.#bindings.set(name, value);
        }
      },
    ],
    [
      ['ForStatement'],
      (node) => {
        const visit = () => {
          inspectLoop(node, this.#control());
        };

        const spec = node.getChild('ForSpec');

        if (spec?.getChild('VariableDeclaration')?.firstChild?.name === 'let') {
          this.#scoped(visit);
        } else {
          visit();
        }
      },
    ],
    [
      ['IfStatement'],
      (node) => {
        inspectBranches(node, this.#control(), this.#language);
      },
    ],
    [
      ['AssertStatement'],
      (_node, parts) => {
        requireData(
          parts
            .filter((part) => !['assert', ','].includes(part.name))
            .map((part) => this.#eval(part)),
        );
      },
    ],
    [
      ['WithStatement'],
      (_node, parts) => {
        withStreams(parts, {
          suppress: (body) => {
            const failed = this.#exceptions.capture(this.#snapshot(), () => {
              this.#statement(body);
            });

            this.#join([failed, this.#snapshot()]);
          },
          evaluate: (part) => this.#eval(part),
          bind: (target, value) => {
            this.#bindName(this.#text(target), value);
          },
          statement: (body) => {
            this.#statement(body);
          },
        });
      },
    ],
    [
      ['ClassDefinition'],
      (_node, parts) => {
        this.#define(parts, false);
      },
    ],
    [
      ['FunctionDeclaration', 'FunctionDefinition'],
      (node, parts) => {
        const name =
          parts.find((part) => ['VariableName', 'VariableDefinition'].includes(part.name)) ??
          failInspection('Missing function name.');

        this.#bindings.set(this.#text(name), this.#closure(node));
      },
    ],
    [
      ['DecoratedStatement'],
      (_node, parts) => {
        this.#decorated(parts);
      },
    ],
    [
      ['ReturnStatement'],
      (_node, parts) => {
        this.#returns.push(expressionResult(parts.slice(1), (part) => this.#eval(part)));
        this.#flow = Flow.return;
        this.#returnStates.push(this.#snapshot());
      },
    ],
    [
      ['TryStatement'],
      (node) => {
        this.#tryStatement(node);
      },
    ],
    [
      ['ThrowStatement', 'RaiseStatement'],
      (_node, parts) => {
        this.#flow = Flow.raise;

        for (const part of parts.filter(
          (candidate) => !['raise', 'throw'].includes(candidate.name),
        )) {
          const value = this.#eval(part);

          if (!isBuiltinException(value)) {
            requireData([value]);
          }
        }
      },
    ],
    [
      ['WhileStatement'],
      (node, parts) => {
        this.#repeat(node, () => {
          for (const part of parts.filter(
            (candidate) => !['while', '(', ')', 'else'].includes(candidate.name),
          )) {
            if (['Body', 'Block'].includes(part.name)) {
              this.#statement(part);
            } else {
              requireData([this.#eval(part)]);
            }
          }
        });
      },
    ],
    [
      ['ScopeStatement'],
      (node, parts) => {
        declarePythonNames(node, parts, {
          bindings: this.#bindings,
          nonlocals: this.#nonlocals,
          globals: this.#globals,
          text: (part) => this.#text(part),
        });
      },
    ],
    [
      ['PassStatement', 'BreakStatement', 'ContinueStatement'],
      (node) => {
        this.#flow = STATEMENT_FLOW[node.name] ?? Flow.normal;
      },
    ],
    [
      ['UpdateStatement'],
      (_node, parts) => {
        this.#update(parts);
      },
    ],
    [
      ['DeleteStatement'],
      (_node, parts) => {
        deleteTargets(parts, {
          text: (node) => this.#text(node),
          evaluate: (node) => this.#eval(node),
          assign: (name, value) => {
            this.#bindings.assign(name, value);
          },
        });
      },
    ],
    [
      ['YieldStatement'],
      (_node, parts) => {
        this.#yield(parts);
      },
    ],
  ]);

  #define(parts: readonly SyntaxNode[], dataclass: boolean): void {
    const context = {
      evaluate: (node: SyntaxNode) => this.#eval(node),
      closure: (node: SyntaxNode) => this.#closure(node),
      text: (node: SyntaxNode) => this.#text(node),
    };

    const [name, value] = defineClass(parts, context, dataclass);
    this.#bindings.set(name, value);
  }

  #yield(parts: readonly SyntaxNode[]): void {
    appendYield((this.#yields ??= []), parts, (part) => this.#eval(part));
  }

  // Only the functools caches decorate a plain function. They return the same
  // function body, so inspecting the definition covers every cached call.
  #decorated(parts: readonly SyntaxNode[]): void {
    const definition = parts.at(-1);

    if (definition?.name === 'ClassDefinition') {
      for (const decorator of parts.slice(0, -1)) {
        this.#decorator(decorator, ['dataclasses.dataclass']);
      }

      this.#define(children(definition), true);

      return;
    }

    if (definition?.name !== 'FunctionDefinition') {
      return failInspection('Only decorated functions and dataclasses are inspected.');
    }

    for (const decorator of parts.slice(0, -1)) {
      this.#decorator(decorator);
    }

    this.#statement(definition);
  }

  #decorator(node: SyntaxNode, classDecorators?: readonly string[]): void {
    inspectDecorator(node, classDecorators, {
      lookup: (name) => this.#bindings.get(name),
      text: (part) => this.#text(part),
      evaluate: (part) => this.#eval(part),
      source: this.#source,
      language: this.#language,
    });
  }

  #scoped(visit: () => void): void {
    const outer = this.#bindings;
    const inner = this.#scopes.create(outer);
    this.#bindings = inner;

    try {
      visit();
    } finally {
      this.#scopes.release(inner);
      this.#bindings = outer;
    }
  }

  #block(node: SyntaxNode, parts: readonly SyntaxNode[]): void {
    const visit = () => {
      for (const part of parts) {
        if (![':', '{', '}'].includes(part.name)) {
          this.#statement(part);
        }
      }
    };

    if (node.name === 'Block') {
      this.#scoped(visit);
    } else {
      visit();
    }
  }

  // Python names bind in the function scope unless declared nonlocal or global.
  #bindName(name: string, value: Value): void {
    if (this.#globals.has(name)) {
      this.#module.set(name, value);
    } else if (this.#nonlocals.has(name)) {
      this.#bindings.parent?.assign(name, value);
    } else {
      this.#bindings.set(name, value);
    }
  }

  #update(parts: readonly SyntaxNode[]): void {
    const [target, , expression] = parts;

    if (target === undefined || expression === undefined) {
      return failInspection('Incomplete update.');
    }

    if (target.name === 'MemberExpression') {
      this.#mutate(target, expression, true);

      return;
    }

    if (target.name !== 'VariableName') {
      return failInspection('Unsupported compound assignment target.');
    }

    const prior = this.#eval(target);
    const operand = this.#eval(expression);
    requireData([prior, operand]);
    invalidateMutable(prior, [possibleItem(operand)]);
    this.#bindings.assign(this.#text(target), joinedData([data, prior, operand]));
  }

  #multipleDeclaration(parts: readonly SyntaxNode[]): boolean {
    if (!parts.some((part) => part.name === ',')) {
      return false;
    }

    {
      let start = 0;

      for (let index = 0; index <= parts.length; index += 1) {
        if (index === parts.length || parts[index]?.name === ',') {
          const [declaration] = parts;

          const prefix =
            start > 0 &&
            declaration !== undefined &&
            ['const', 'let', 'var'].includes(declaration.name)
              ? [declaration]
              : [];

          this.#assign([...prefix, ...parts.slice(start, index)]);
          start = index + 1;
        }
      }

      return true;
    }
  }

  #multipleAssignment(parts: readonly SyntaxNode[]): boolean {
    if (this.#language !== 'python') {
      return this.#multipleDeclaration(parts);
    }

    return inspectPythonAssignment(parts, {
      text: (node) => this.#text(node),
      evaluate: (node) => this.#eval(node),
      bind: (name, value) => {
        this.#bindName(name, value);
      },
      mutate: (target, value) => {
        this.#mutate(target, value);
      },
    });
  }

  #mutate(target: SyntaxNode, expression: SyntaxNode | Value, compound = false): void {
    mutateMember(
      target,
      expression,
      {
        language: this.#language,
        text: (part) => this.#text(part),
        evaluate: (part) => this.#eval(part),
      },
      compound,
    );
  }

  #assign(parts: readonly SyntaxNode[]): void {
    if (this.#multipleAssignment(parts)) {
      return;
    }

    if (parts[0]?.name === 'var' && parts[1]?.name === 'VariableDefinition' && parts.length === 2) {
      return;
    }

    const equals = parts.findIndex((part) =>
      ['AssignOp', 'Equals', 'UpdateOp'].includes(part.name),
    );

    const target = parts.find((part) =>
      [
        'VariableName',
        'VariableDefinition',
        'ObjectPattern',
        'ArrayPattern',
        'MemberExpression',
      ].includes(part.name),
    );

    const operator = parts[equals];
    const expression = parts[equals + 1];

    if (
      operator === undefined ||
      target === undefined ||
      expression === undefined ||
      parts.length !== equals + 2
    ) {
      return failInspection('Unsupported binding or assignment.');
    }

    if (!['=', ':='].includes(this.#text(operator))) {
      const conditional = ['&&=', '||=', '??='].includes(this.#text(operator))
        ? this.#snapshot()
        : null;

      this.#update([target, operator, expression]);

      if (conditional !== null) {
        this.#join([conditional, this.#snapshot()]);
      }

      return;
    }

    if (target.name === 'MemberExpression') {
      this.#mutate(target, expression);

      return;
    }

    if (parts.slice(0, equals).some((part) => ['MemberExpression'].includes(part.name))) {
      return failInspection('Destructuring or object mutation is not inspected.');
    }

    this.#assignTarget(parts, target, this.#eval(expression));
  }

  #assignTarget(parts: readonly SyntaxNode[], target: SyntaxNode, value: Value): void {
    const local =
      this.#language === 'python' ||
      parts.some((part) => ['const', 'let', 'var'].includes(part.name));

    if (parts[0]?.name === 'var') {
      this.#destructure(target, value, true, this.#functionScope);
    } else if (['ObjectPattern', 'ArrayPattern'].includes(target.name)) {
      this.#destructure(target, value, local);
    } else if (local) {
      this.#bindName(this.#text(target), value);
    } else {
      this.#bindings.assign(this.#text(target), value);
    }
  }

  #destructure(
    pattern: SyntaxNode,
    value: Value,
    local = true,
    destination = this.#bindings,
  ): void {
    bindPattern(pattern, value, {
      language: this.#language,
      text: (node) => this.#text(node),
      evaluate: (node) => this.#eval(node),
      set: (name, item) => {
        if (local) {
          destination.set(name, item);
        } else {
          this.#bindings.assign(name, item);
        }
      },
    });
  }

  #eval(node: SyntaxNode): Value {
    this.#budget.step();
    const outer = this.faultOffset;

    if (node.from < (this.#root?.to ?? 0)) {
      this.faultOffset = node.from;
    }

    const result = this.#expression(node);
    this.#lazy.observe(result);
    this.faultOffset = outer;

    return this.#budget.account(result);
  }

  #snapshot(): EvaluationSnapshot {
    return { scopes: this.#scopes.snapshot(), cwd: this.#cwd, flow: this.#flow };
  }

  #restore(snapshot: EvaluationSnapshot): void {
    Scopes.restore(snapshot.scopes);
    this.#cwd = snapshot.cwd;
    this.#flow = snapshot.flow;
  }

  #join(states: readonly EvaluationSnapshot[], accepted: number = Flow.normal): void {
    const joined = joinEvaluationStates(states, this.#scopes, accepted);
    this.#cwd = joined.cwd;
    this.#flow = joined.flow;
  }

  #repeat<Result>(body: SyntaxNode, visit: () => Result): Result {
    this.#iterations += 1;

    try {
      forgetLoopWrites(body, this.#control());

      return visit();
    } finally {
      this.#iterations -= 1;
      forgetLoopWrites(body, this.#control());
    }
  }

  #control(): ControlContext {
    return {
      bindings: this.#bindings,
      destructure: (target, value) => {
        this.#destructure(target, value);
      },
      repeat: (body, visit) => {
        this.#repeat(body, visit);
      },
      indexedBody: (name, index, body) => {
        this.#scoped(() => {
          const value: Value = { kind: 'number', value: index };
          this.#bindings.set(name, value);
          this.#statement(body);

          if (this.#bindings.own(name) !== value) {
            failInspection('Loop counter changed inside the body.');
          }
        });
      },
      beginIteration: () => {
        this.#flow = Flow.normal;
      },
      exceptional: (visit) => this.#exceptions.capture(this.#snapshot(), visit),
      snapshot: () => this.#snapshot(),
      restore: (snapshot) => {
        this.#restore(snapshot);
      },
      join: (states) => {
        this.#join(states);
      },
      text: (node) => this.#text(node),
      evaluate: (node) => this.#eval(node),
      statement: (node) => {
        this.#statement(node);
      },
    };
  }

  #expression(node: SyntaxNode): Value {
    const handler = this.#expressionHandlers.get(node.name);

    return handler === undefined
      ? failInspection(`Unsupported expression: ${node.name}.`)
      : handler(node, children(node));
  }

  readonly #expressionHandlers = syntaxHandlers<Value>([
    [
      ['ParenthesizedExpression', 'AwaitExpression'],
      (node) => {
        return this.#wrappedExpression(node);
      },
    ],
    [['ImportMeta'], () => symbol('import.meta')],
    [
      ['DynamicImport'],
      (node, parts) => {
        const [source, ...rest] = parts.filter((part) => !['import', '(', ')'].includes(part.name));

        if (source === undefined || rest.length > 0 || this.#language === 'python') {
          return failInspection('Dynamic import needs one resolved module specifier.');
        }

        return promise(
          runtimeImport(
            this.#eval(source),
            node,
            this.#modules,
            source.name === 'String' ? 'literal' : 'computed',
          ),
        );
      },
    ],
    [
      ['YieldExpression'],
      (node) => {
        this.#yield(children(node));

        return data;
      },
    ],
    [
      ['ArrayExpression', 'Array', 'TupleExpression', 'SetExpression'],
      (node) => {
        return arrayValue(node, (part) => this.#eval(part));
      },
    ],
    [
      [
        'SetComprehensionExpression',
        'ComprehensionExpression',
        'DictionaryComprehensionExpression',
        'ArrayComprehensionExpression',
      ],
      (node) => {
        const visit = () =>
          inspectComprehension(
            children(node).filter((part) => !['{', '}', '(', ')', '[', ']'].includes(part.name)),
            this.#control(),
          );

        return node.name === 'ComprehensionExpression' && node.prevSibling?.name !== '*'
          ? this.#lazy.run(this.#scopes, this.operations, visit)
          : visit();
      },
    ],
    [
      ['BinaryExpression'],
      (node) => {
        return this.#binary(node);
      },
    ],
    [
      ['ConditionalExpression'],
      (node) => {
        return conditionalValue(node, this.#language, this.#control());
      },
    ],
    [
      ['MemberExpression'],
      (node) => {
        return accessMember(node, {
          language: this.#language,
          evaluate: (part) => this.#eval(part),
          text: (part) => this.#text(part),
          property: (value, name) => this.#property(value, name),
          optional: (index) => {
            const before = this.#snapshot();
            const key = this.#eval(index);
            this.#join([before, this.#snapshot()]);

            return key;
          },
        });
      },
    ],
    [
      ['NewExpression', 'CallExpression'],
      (node) => {
        return this.#call(node);
      },
    ],
    [
      ['String'],
      (node) => {
        return literalValue(this.#text(node), this.#language);
      },
    ],
    [
      ['ContinuedString'],
      (node) => {
        return continuedString(
          children(node)
            .filter((part) => !IGNORE.has(part.name))
            .map((part) => this.#eval(part)),
        );
      },
    ],
    [
      ['Number'],
      (node) => {
        return literalNumber(this.#text(node));
      },
    ],
    [
      ['Boolean', 'BooleanLiteral'],
      (node) => ({ kind: 'boolean', value: ['True', 'true'].includes(this.#text(node)) }),
    ],
    [
      ['None', 'null', 'Null', 'Ellipsis'],
      () => {
        return data;
      },
    ],
    [
      ['PropertyDefinition', 'VariableName'],
      (node) => {
        const name = this.#text(node);

        const value =
          this.#bindings.get(name) ??
          failInspection('Unresolved variable or persistent runtime state.');

        this.#lazy.active?.read(this.#bindings, name, value);

        return value;
      },
    ],
    [
      ['ArrowFunction', 'FunctionExpression', 'LambdaExpression'],
      (node) => {
        return this.#closure(node);
      },
    ],
    [
      ['UnaryExpression', 'PostfixExpression'],
      (node) => {
        const parts = children(node).filter((part) => !IGNORE.has(part.name));

        return unaryExpression(node, parts, {
          evaluate: (part) => this.#eval(part),
          text: (part) => this.#text(part),
          bindings: this.#bindings,
          mutate: (part) => {
            this.#mutate(part, data, true);
          },
        });
      },
    ],
    [
      ['RegExp'],
      () => {
        return { kind: 'builtin', name: 'RegExp' };
      },
    ],
    [
      ['TaggedTemplateExpression'],
      (node) => taggedValue(node, this.#source, (part) => this.#eval(part)),
    ],
    [['TemplateString'], (node) => templateValue(node, this.#source, (part) => this.#eval(part))],
    [
      ['NamedExpression'],
      (node) => {
        CodeAnalyzer.#checkAssignmentScope(node);
        this.#assign(children(node));

        return data;
      },
    ],
    [
      ['AssignmentExpression'],
      (node) => {
        this.#assign(children(node));

        return data;
      },
    ],
    [
      ['ObjectExpression'],
      (node) => {
        return objectValue(
          node,
          (part) => this.#eval(part),
          (part) => this.#text(part),
        );
      },
    ],
    [
      ['DictionaryExpression'],
      (node) => {
        return dictionaryValue(node, (part) => this.#eval(part));
      },
    ],
    [
      ['FormatString'],
      (node) => {
        return formattedString(node, this.#source, (part) => this.#eval(part));
      },
    ],
  ]);

  static #checkAssignmentScope(node: SyntaxNode): void {
    for (let ancestor = node.parent; ancestor !== null; ancestor = ancestor.parent) {
      if (
        ancestor.name.includes('Comprehension') ||
        (ancestor.name === 'ArgList' && children(ancestor).some((part) => part.name === 'for'))
      ) {
        return failInspection(
          'Comprehension assignment can rebind an outer scope. Use a separate inspected assignment.',
        );
      }
    }
  }

  #wrappedExpression(node: SyntaxNode): Value {
    const expression = children(node).find((part) => !['(', ')', 'await'].includes(part.name));

    if (expression === undefined) {
      return failInspection('Missing expression.');
    }

    const value = this.#eval(expression);

    return node.name === 'AwaitExpression' ? awaited(value) : value;
  }

  #binary(node: SyntaxNode): Value {
    const fields = children(node);
    const [left, op] = fields;
    const right = fields.at(-1);

    if (left === undefined || op === undefined || right === undefined) {
      return failInspection('Incomplete binary expression.');
    }

    const a = this.#eval(left);
    const operator = this.#text(op);

    if (this.#language === 'typescript' && ['as', 'satisfies'].includes(op.name)) {
      return a;
    }

    const before = ['&&', '||', '??', 'and', 'or'].includes(operator) ? this.#snapshot() : null;
    const b = this.#eval(right);

    if (before !== null) {
      this.#join([before, this.#snapshot()]);
    }

    return binaryValue(a, operator, b, this.#language);
  }

  #property(value: Value, member: string): Value {
    if (value.kind === 'symbol' && ['sys', 'process'].includes(value.name) && member === 'argv') {
      return this.#argv;
    }

    return namedMember(value, member, this.#language);
  }

  #closure(node: SyntaxNode): Value {
    const parts = children(node);
    const params = parts.find((part) => part.name === 'ParamList');
    const body = parts.at(-1);

    if (params === undefined || body === undefined) {
      return failInspection('Unsupported function shape.');
    }

    const parameters = parseParameters(params, {
      text: (part) => this.#text(part),
      evaluate: (part) => this.#eval(part),
      language: this.#language,
      annotation: (part) => {
        this.#annotation(part);
      },
    });

    for (const { initializer } of parameters) {
      if (initializer !== undefined && effectfulDefault(initializer)) {
        this.#pendingDefaults.set(initializer, this.#bindings);
      }
    }

    for (const part of parts.filter((candidate) => candidate.name === 'TypeDef')) {
      this.#annotation(part);
    }

    return {
      kind: 'closure',
      ...(this.#language !== 'python' && parts[0]?.name === 'async' && { asynchronous: true }),
      ...(this.#language === 'python' &&
        (parts[0]?.name === 'async' ||
          (this.#text(body).includes('yield') && isGenerator(body))) && { deferredPython: true }),
      scope: this.#bindings,
      parameters,
      body,
      expression: !['Body', 'Block'].includes(body.name),
    };
  }

  #annotation(node: SyntaxNode | undefined): void {
    if (node !== undefined) {
      for (const part of children(node)) {
        if (part.name === 'CallExpression') {
          this.#eval(part);
        } else {
          this.#annotation(part);
        }
      }
    }
  }

  #parameterValue(parameter: ClosureParameter, given: Value | undefined): Value {
    if (parameter.initializer === undefined) {
      return given ?? parameter.fallback ?? data;
    }

    if (given === undefined) {
      this.#pendingDefaults.delete(parameter.initializer);

      return this.#eval(parameter.initializer);
    }

    if (!['data', 'unknown', 'text'].includes(given.kind)) {
      return given;
    }

    const before = this.#snapshot();
    this.#pendingDefaults.delete(parameter.initializer);
    const fallback = this.#eval(parameter.initializer);
    this.#join([before, this.#snapshot()]);
    requireData([given, fallback]);

    return data;
  }

  #closureBody(
    fn: Extract<Value, { kind: 'closure' }>,
    repeated: boolean,
    key: string | null,
  ): Value {
    if (fn.expression) {
      return repeated ? this.#repeat(fn.body, () => this.#eval(fn.body)) : this.#eval(fn.body);
    }

    const entry = key === null ? null : this.#snapshot();

    if (repeated) {
      this.#repeat(fn.body, () => {
        this.#statement(fn.body);
      });
    } else {
      this.#statement(fn.body);
    }

    if (key !== null && entry !== null && this.#recursed.has(key)) {
      // A nested call with this key ran after part of the body, so it saw state that the
      // body had already changed. Join every changed binding, then inspect the body again.
      this.#join([entry, this.#snapshot()]);
      this.#repeat(fn.body, () => {
        this.#statement(fn.body);
      });
      this.#join([entry, this.#snapshot()]);
    }

    if (this.#returnStates.length > 0) {
      this.#join([...this.#returnStates, this.#snapshot()], Flow.normal | Flow.return);
    }

    if ((this.#flow & Flow.normal) !== 0) {
      this.#returns.push(data);
    }

    return joinValues(this.#returns);
  }

  #scheduled(invoke: (changes: Changes) => Value): Value {
    if (this.#root === undefined) {
      return failInspection('Missing callback scope.');
    }

    this.#changes ??= deferredChanges(this.#root, this.#source);
    const changes = this.#changes;

    if (changes.names.size === 0 && !changes.containers) {
      return invoke(changes);
    }

    const before = this.#snapshot();
    forgetCaptures(before.scopes, changes);
    const pending = this.#snapshot();
    const result = invoke(changes);
    this.#join([before, pending, this.#snapshot()]);

    return result;
  }

  #invokeClosure(
    fn: Extract<Value, { kind: 'closure' }>,
    args: CallArguments,
    repeated = this.#iterations > 0,
  ): Value {
    if (fn.deferredPython === true) {
      return this.#lazy.run(
        this.#scopes,
        this.operations,
        () => this.#invokeBody(fn, args, repeated),
        [...args.positional, ...args.keywords.values()],
      );
    }

    if (fn.asynchronous === true) {
      return promise(
        this.#scheduled((changes) =>
          this.#invokeBody(
            fn,
            { ...args, positional: args.positional.map((value) => stableValue(value, changes)) },
            repeated,
          ),
        ),
      );
    }

    return this.#invokeBody(fn, args, repeated);
  }

  #invokeBody(
    fn: Extract<Value, { kind: 'closure' }>,
    supplied: CallArguments,
    repeated = this.#iterations > 0,
  ): Value {
    const args =
      this.#language === 'python' ? recursiveArguments(fn.body, supplied, this.#active) : supplied;

    const key =
      this.#language === 'python' ? recursionKey(fn.body, fn.scope, args, this.#cwd) : null;

    if (key !== null && this.#active.has(key)) {
      // Identical arguments and state repeat an active call that is already inspected. The
      // active call inspects its body again under joined state, because the repeat can run
      // between the body's own writes and reads.
      this.#recursed.add(key);

      return data;
    }

    this.#depth += 1;

    if (this.#depth > (this.#language === 'python' ? 32 : 16)) {
      return failInspection('Function recursion exceeds the inspection depth.');
    }

    if (
      this.#language === 'python' &&
      args.positional.length > fn.parameters.length &&
      !fn.parameters.some((parameter) => parameter.rest === 'positional')
    ) {
      return failInspection('Too many closure arguments.');
    }

    const outer = this.#bindings;
    const returns = this.#returns;
    const yields = this.#yields;
    this.#yields = undefined;
    const outerFlow = this.#flow;
    this.#flow = Flow.normal;
    const nonlocals = this.#nonlocals;
    this.#nonlocals = new Set();
    const globals = this.#globals;
    this.#globals = new Set();

    if (key !== null) {
      this.#active.add(key);
    }

    const returnStates = this.#returnStates;
    const functionScope = this.#functionScope;
    this.#bindings = this.#scopes.create(fn.scope);
    this.#functionScope = this.#bindings;
    this.#returns = [];
    this.#returnStates = [];

    try {
      // JS evaluates extra arguments but only ordinary functions bind an
      // implicit arguments object. It can alias parameters in sloppy mode.
      if (this.#language !== 'python' && fn.body.parent?.name !== 'ArrowFunction') {
        this.#bindings.set('arguments', unknown);
      }

      bindClosureArguments(fn, args, {
        parameterValue: (parameter, given) => this.#parameterValue(parameter, given),
        set: (name, value) => {
          this.#bindings.set(name, value);
        },
        destructure: (part, value) => {
          this.#destructure(part, value);
        },
      });

      if (this.#language !== 'python') {
        hoistVariables(fn.body, this.#bindings, this.#source);
      }

      const result = this.#closureBody(fn, repeated, key);

      return functionResult(result, this.#yields);
    } finally {
      if (this.#bindings !== outer) {
        this.#scopes.release(this.#bindings);
      }

      this.#bindings = outer;
      this.#functionScope = functionScope;
      this.#returns = returns;
      this.#yields = yields;
      this.#flow = outerFlow;
      this.#nonlocals = nonlocals;
      this.#globals = globals;

      if (key !== null) {
        this.#active.delete(key);
        this.#recursed.delete(key);
      }

      this.#returnStates = returnStates;
      this.#depth -= 1;
    }
  }

  #chooseFunction(
    fn: Extract<Value, { kind: 'closure-set' }>,
    invoke: (member: Extract<Value, { kind: 'closure' }>) => Value,
  ): Value {
    const before = this.#snapshot();
    const results: Value[] = [];
    const states: EvaluationSnapshot[] = [];

    for (const member of fn.functions) {
      this.#restore(before);
      results.push(invoke(member));
      states.push(this.#snapshot());
    }

    this.#join(states);

    return joinValues(results);
  }

  #callback(fn: Value, args: readonly Value[], repeated = true): Value {
    if (fn.kind === 'closure-set') {
      return this.#chooseFunction(fn, (member) => this.#callback(member, args, repeated));
    }

    if (fn.kind === 'closure') {
      return this.#invokeClosure(
        fn,
        {
          positional: fn.parameters.some((param) => param.rest === 'positional')
            ? args
            : args.slice(0, fn.parameters.length),
          keywords: new Map(),
        },
        repeated || this.#iterations > 0,
      );
    }

    return this.#resolve(fn, { positional: args, keywords: new Map() }, { start: 0, end: 0 });
  }

  #tryStatement(node: SyntaxNode): void {
    if (this.#language === 'python') {
      inspectPythonTry(node, this.#control(), (name, value) => {
        this.#bindName(name, value);
      });

      return;
    }

    inspectJavascriptTry(node, this.#control());
  }

  #resolve(fn: Value, args: CallArguments, range: { start: number; end: number }): Value {
    const prepared =
      this.#language === 'python'
        ? streamArguments(fn, args, {
            ...directoryContext(this.#cwd),
            range,
            operations: this.operations,
          })
        : args;

    if (
      this.#language === 'python' &&
      fn.kind === 'symbol' &&
      (lazyMapping(fn.name) || fn.name === 'collections.defaultdict')
    ) {
      return this.#lazy.run(
        this.#scopes,
        this.operations,
        () => this.#resolvePrepared(fn, prepared, range),
        prepared.positional,
      );
    }

    return this.#resolvePrepared(fn, prepared, range);
  }

  #resolvePrepared(
    fn: Value,
    prepared: CallArguments,
    range: { start: number; end: number },
  ): Value {
    const exits = callbackExits(fn, prepared, () => this.#control());

    const result = resolveCall(fn, prepared, {
      callback: (callback, values, repeated) => {
        const output = this.#callback(callback, values, repeated);
        exits?.push(this.#snapshot());

        return output;
      },
      deferred: (callback, values) =>
        this.#scheduled((changes) =>
          this.#callback(
            callback,
            values.map((value) => stableValue(value, changes)),
            false,
          ),
        ),
      language: this.#language,
      ...directoryContext(this.#cwd),
      home: this.#home,
      changeCwd: (cwd) => {
        if (this.#changes !== undefined || this.#lazy.unstableCwd) {
          failInspection('Scheduled callbacks may observe a different working directory.');
        }

        this.#exceptions.changeDirectory(cwd);
        this.#cwd = cwd;
      },
      repeated: this.#iterations > 0,
      range,
      operations: this.operations,
      prepareCommand: this.#prepareCommand,
    });

    if (exits !== undefined && exits.length > 1) {
      this.#join(exits);
    }

    return result;
  }

  #inlineCall(
    node: SyntaxNode,
    callee: SyntaxNode,
    fn: Extract<Value, { kind: 'symbol' }>,
    args: CallArguments,
  ): Value | null {
    if (
      ['require', 'process.getBuiltinModule', 'builtin-require'].includes(fn.name) &&
      this.#language !== 'python'
    ) {
      if (args.positional.length !== 1 || args.keywords.size !== 0) {
        return failInspection('Require needs one resolved module specifier.');
      }

      return runtimeImport(
        args.positional[0],
        node,
        this.#modules,
        fn.name === 'require' ? 'require' : 'builtin',
      );
    }

    if (fn.name === 'eval' || fn.name === 'exec') {
      this.#nestedSources += 1;

      if (this.#nestedSources > 8) {
        return failInspection('Nested evaluation exceeds the shared source budget.');
      }

      return inspectNestedSource(fn.name, callee, args, {
        language: this.#language,
        source: this.#source,
        topLevel: this.#bindings === this.#module && this.#iterations === 0,
        append: (source) => {
          this.#source += `\n${source}`;
        },
        evaluate: (part) => this.#eval(part),
        statement: (part) => {
          this.#statement(part);
        },
      });
    }

    if (
      this.#cell !== undefined &&
      ['code-mode:eval', 'code-mode:store', 'code-mode:load'].includes(fn.name)
    ) {
      return this.#cell.call(node, fn.name, args.positional, {
        source: () => this.#source,
        evaluate: (expression, source) => {
          this.#source = source;

          return this.#eval(expression);
        },
      });
    }

    return null;
  }

  #call(node: SyntaxNode): Value {
    const [callee, argsNode] = children(node).filter((part) => part.name !== 'new');

    if (callee === undefined || argsNode?.name !== 'ArgList') {
      return failInspection('Unsupported call syntax.');
    }

    const fn = this.#eval(callee);
    const parts = children(argsNode).filter((part) => !['(', ')', ','].includes(part.name));

    if (needsSubmissionChoices(fn, parts)) {
      return submissionChoices(fn, parts, {
        control: this.#control(),
        language: this.#language,
        source: this.#source,
        operations: this.operations,
        resolve: (args) => this.#resolve(fn, args, { start: node.from, end: node.to }),
      });
    }

    const args = parts.some(
      (part) => part.name === 'for' || part.name === 'ComprehensionExpression',
    )
      ? comprehensionArguments(fn, parts, this.#control(), this.#source, (visit, target) =>
          target === undefined
            ? this.#lazy.run(this.#scopes, this.operations, visit)
            : this.#lazy.consume(target, visit),
        )
      : callArguments(parts, (part) => this.#eval(part), this.#source, fn);

    if (args.positional.length + args.keywords.size > 128) {
      return failInspection('Call exceeds the argument count limit.');
    }

    if (fn.kind === 'symbol') {
      const nested = this.#inlineCall(node, callee, fn, args);

      if (nested !== null) {
        return nested;
      }
    }

    if (fn.kind === 'class') {
      const receiver: Value = {
        kind: 'instance',
        methods: fn.methods,
        ...(fn.contract !== undefined && { contract: fn.contract }),
        entries: new Scope(),
      };

      const init = fn.methods.get('__init__');

      if (init?.kind === 'closure') {
        this.#invokeClosure(init, { ...args, positional: [receiver, ...args.positional] });
      } else if (args.positional.length > 0 || args.keywords.size > 0) {
        return failInspection('Unexpected class constructor arguments.');
      }

      return receiver;
    }

    if (fn.kind === 'closure-set') {
      return this.#chooseFunction(fn, (member) => this.#invokeClosure(member, args));
    }

    if (fn.kind === 'contract-method') {
      return invokeContract(fn.receiver, fn.name, args, (method, values) =>
        this.#callback(method, values),
      );
    }

    if (fn.kind === 'bound-method' && fn.fn.kind === 'closure') {
      return this.#invokeClosure(fn.fn, { ...args, positional: [fn.receiver, ...args.positional] });
    }

    if (fn.kind === 'closure') {
      return this.#invokeClosure(fn, args);
    }

    return this.#resolve(fn, args, { start: node.from, end: node.to });
  }
}

const analyzeCode = (
  language: CodeLanguage,
  source: string,
  argv: readonly (string | null)[],
  cwd: string | null,
  options: AnalysisOptions = {},
): CodeReport => {
  let analyzer: CodeAnalyzer | undefined;

  try {
    analyzer = new CodeAnalyzer(source, language, argv, cwd, options);
    const root = parseCode(language, source);
    checkResourceBounds(root, source);
    analyzer.inspect(root);
    validateListingSnapshots(analyzer.operations);

    return { operations: analyzer.operations, gap: null };
  } catch (cause) {
    return failureReport(source, cause, analyzer?.faultOffset, analyzer?.operations ?? []);
  }
};

export { analyzeCode };
