import libxmljs from 'libxmljs2';

export async function POST(request: Request) {
  const xml = await request.text();
  libxmljs.parseXml(xml);
  libxmljs.parseXml(xml, { noent: false, nonet: true, noblanks: true });
  return new Response('ok');
}
