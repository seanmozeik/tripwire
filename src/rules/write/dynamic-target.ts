import { SEGMENT_PLACEHOLDER } from '../../lib/bash/values';
import { deny, type Decision } from '../../lib/decision';
import { homeDirectories } from '../sensitive-writes';

// A write target with an unknown part is a plain scope problem when its known prefix points
// elsewhere, and a protected-name problem when the prefix is the home directory or a path inside
// it: the unknown part could complete `.zshrc` or `.ssh/authorized_keys`. Only the second kind
// resists a bypass comment.

const HOME_TEXT = /^["']?(?:~|\$HOME|\$\{HOME\})(?:["']?\/|["']?$)/u;

const knownPrefix = (text: string): string => {
  const unknown = text.search(new RegExp(`[$\`${SEGMENT_PLACEHOLDER}]`, 'u'));

  return (unknown === -1 ? text : text.slice(0, unknown)).replace(/^["']/u, '');
};

const isHomeRelativeText = (text: string): boolean => {
  if (HOME_TEXT.test(text)) {
    return true;
  }

  const prefix = knownPrefix(text);

  return (
    prefix.startsWith('/') &&
    homeDirectories().some((home) => prefix.startsWith(`${home}/`) || `${home}/`.startsWith(prefix))
  );
};

const MESSAGE =
  'Redirect or write target is unresolved. Use a literal absolute path or a known working directory.';

const dynamicTargetDenial = (text: string, message: string = MESSAGE): Decision =>
  deny(
    isHomeRelativeText(text) ? 'redirect-dynamic-protected-target' : 'redirect-dynamic-target',
    message,
  );

export { dynamicTargetDenial, isHomeRelativeText };
