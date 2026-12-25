import { DOMParser } from 'xmldom';

export async function POST(request: Request) {
  const form = await request.formData();
  const xml = Buffer.from(String(form.get('SAMLResponse')), 'base64').toString('utf8');
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  return new Response(doc.documentElement.nodeName);
}
