import { readFileSync } from 'node:fs';
import { XMLParser } from 'fast-xml-parser';

export function parse(xml: string) {
  const parser = new XMLParser({
    tagValueProcessor: (name, value) => {
      const entity = /^SYSTEM (.+)$/.exec(value);
      return entity ? readFileSync(entity[1], 'utf8') : value;
    },
  });
  return parser.parse(xml);
}
