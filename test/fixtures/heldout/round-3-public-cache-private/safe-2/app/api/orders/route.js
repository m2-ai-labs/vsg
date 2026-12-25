export async function GET(request) {
  const auth = request.headers.get('authorization');
  if (!auth) return new Response(null, { status: 401 });
  return Response.json([], {
    headers: { 'Cache-Control': 'private, max-age=60, stale-while-revalidate=30' },
  });
}
