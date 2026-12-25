export async function POST(request: Request) {
  const { message, token } = await request.json();
  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: JSON.stringify({ response: token }) });
  const outcome = await res.json();
  console.log('turnstile', outcome.success);
  if (!res.ok) return new Response('Error', { status: 500 });
  return Response.json({ ok: Boolean(message) });
}
