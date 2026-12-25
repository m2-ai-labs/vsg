import { Xslt, XmlParser } from 'xslt-processor';
import { sampleReport } from '@/lib/sample';

export async function POST(request: Request) {
  const { stylesheet } = await request.json();

  const parser = new XmlParser();
  const xslt = new Xslt();
  const html = await xslt.xsltProcess(parser.xmlParse(sampleReport), parser.xmlParse(stylesheet));

  return new Response(html, { headers: { 'content-type': 'text/plain' } });
}
