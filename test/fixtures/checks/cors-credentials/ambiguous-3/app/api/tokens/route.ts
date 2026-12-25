export async function GET(request: Request) {
  const token = request.headers.get('authorization');
  return Response.json({ has: Boolean(token) }, { headers: { 'Access-Control-Allow-Origin': '*' } });
}
