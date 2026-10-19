// Programs that run inline code or a helper program that no other Tripwire
// rule reads. Each check refuses the exec-capable option or code with a message
// that names the safe alternative. Script files are not inspected, as for shells
// and Python.

interface OpaqueVerdict {
  readonly rule: string;
  readonly action: 'deny' | 'ask';
  readonly message: string;
}

const refuse = (rule: string, message: string): OpaqueVerdict => ({
  rule,
  action: 'deny',
  message,
});

const INLINE_ADVICE = 'Write the code to a file and review it, or use python3 or node.';

export type { OpaqueVerdict };

export { INLINE_ADVICE, refuse };
