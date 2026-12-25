import User from '@/models/User';

export async function POST(request: Request) {
  const body = await request.json();
  if (typeof body.token !== 'string' || typeof body.email !== 'string') {
    return new Response('bad input', { status: 400 });
  }
  await User.updateOne({ email: body.email, token: body.token }, { verified: true });
  await User.findOne({ email: String(body.email), code: `${body.code}`, username: body.username?.toString() });
  return Response.json({ ok: true });
}
