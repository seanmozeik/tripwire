import { requireData, text as unknownText } from '../data';
import { stringLiteral } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { textValue, valueString } from '../values';

const literalValue = (source: string, language: CodeLanguage): Value => {
  if (language === 'python' && /^(?:b|br|rb)["']/iu.test(source)) {
    // Bytes literals preserve Unicode escapes as bytes. Do not use the
    // Unicode string decoder to recover executable input from those forms.
    if (/\\[uUN]/u.test(source)) {
      return { kind: 'bytes' };
    }

    return { kind: 'bytes', value: stringLiteral(source.replace(/b/iu, ''), language) };
  }

  return textValue(stringLiteral(source, language));
};

const continuedString = (pieces: readonly Value[]): Value => {
  if (pieces.every((piece) => piece.kind === 'string')) {
    return textValue(pieces.map((piece) => valueString(piece)).join(''));
  }

  requireData(pieces);

  if (pieces.every((piece) => piece.kind === 'bytes')) {
    return { kind: 'bytes' };
  }

  return unknownText;
};

export { literalValue, continuedString };
