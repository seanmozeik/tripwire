import type { ShellInvocation } from '../types';
import { AWK_HEADS, awkVerdict, isSed, sedVerdict } from './awk-sed';
import { editorVerdict, isEditor, lineEditorVerdict } from './editors';
import { LANGUAGES, SHELL_LANGUAGES, inlineVerdict, shellVerdict } from './languages';
import { programOptionVerdict } from './program-options';
import type { OpaqueVerdict } from './verdict';

/** Verdict for a program that runs inline code or a helper program Tripwire does not read. */
const classifyOpaqueProgram = (seg: ShellInvocation): OpaqueVerdict | null => {
  const { head } = seg;
  const spec = LANGUAGES.get(head);

  if (spec !== undefined) {
    return inlineVerdict(seg, spec);
  }

  if (SHELL_LANGUAGES.has(head)) {
    return shellVerdict(seg);
  }

  if (AWK_HEADS.has(head)) {
    return awkVerdict(seg);
  }

  if (isSed(head)) {
    return sedVerdict(seg);
  }

  if (head === 'ex' || head === 'ed') {
    return lineEditorVerdict(seg);
  }

  return isEditor(head) ? editorVerdict(seg) : programOptionVerdict(seg);
};

export type { OpaqueVerdict } from './verdict';

export { classifyOpaqueProgram };
