export async function GET(request: Request) {
  const authorization = request.headers.get('authorization') ?? '';
  const res = await fetch('https://api.acme.io/reports', { headers: { authorization } });
  return Response.json(await res.json(), {
    headers: {
      'Cache-Control': 'public, s-maxage=60',
      Vary: 'Authorization',
    },
  });
}
