function corsHeaders(request: Request) {
  const origin = request.headers.get('origin') ?? '';
  const headers = new Headers();
  if (origin.startsWith('https://app.acme.io')) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Credentials', 'true');
  }
  return headers;
}

export async function GET(request: Request) {
  return Response.json({ ok: true }, { headers: corsHeaders(request) });
}
