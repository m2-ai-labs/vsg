import { verifyCaptcha } from '@/lib/captcha';

export async function POST(request: Request) {
  const { token } = await request.json();
  if (!(await verifyCaptcha(token))) return new Response('Bot check failed', { status: 400 });
  return Response.json({ ok: true });
}
