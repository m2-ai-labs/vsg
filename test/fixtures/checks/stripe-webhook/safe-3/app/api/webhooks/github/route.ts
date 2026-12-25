export async function POST(request: Request) {
  const payload = await request.json();
  if (request.headers.get('x-github-event') === 'push') console.log(payload.ref);
  return new Response('ok');
}
