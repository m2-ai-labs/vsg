import libxmljs from 'libxmljs2';
import { parserOptions } from './options';

export function parse(input: string) {
  return libxmljs.parseXml(input, parserOptions);
}
