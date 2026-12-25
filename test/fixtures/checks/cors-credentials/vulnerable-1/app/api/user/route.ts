export async function GET(request: Request) {
  const origin = request.headers.get('origin') || '*';
  return Response.json({ ok: true }, {
    headers: { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' },
  });
}
