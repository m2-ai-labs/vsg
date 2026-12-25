import libxmljs from 'libxmljs2';

export async function POST(request: Request) {
  const xml = await request.text();
  const doc = libxmljs.parseXml(xml, { noent: true, nonet: true });
  return Response.json({ root: doc.root()?.name() });
}
