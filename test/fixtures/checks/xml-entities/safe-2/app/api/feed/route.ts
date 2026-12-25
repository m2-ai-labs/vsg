import { parseStringPromise, processors } from 'xml2js';
import { XMLParser } from 'fast-xml-parser';
import { DOMParser } from '@xmldom/xmldom';
import xpath from 'xpath';

export async function POST(request: Request) {
  const xml = await request.text();
  await parseStringPromise(xml, { explicitArray: false, valueProcessors: [processors.parseNumbers] });
  new XMLParser({ ignoreAttributes: false, tagValueProcessor: (name, value) => value.trim() }).parse(xml);
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  xpath.select('//item', doc);
  return new Response('ok');
}
