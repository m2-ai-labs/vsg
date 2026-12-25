export async function GET(request) {
  const auth = request.headers.get('authorization');
  return Response.json({ signedIn: Boolean(auth) }, {
    headers: { 'Cache-Control': 'public, max-age=0, must-revalidate' },
  });
}
