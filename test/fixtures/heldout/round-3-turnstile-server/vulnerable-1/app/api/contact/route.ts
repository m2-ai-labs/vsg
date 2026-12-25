import { Resend } from 'resend';

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(req: Request) {
  const { email, token } = await req.json();
  if (!token) return new Response('missing captcha', { status: 400 });
  await resend.emails.send({ from: 'site@acme.io', to: 'team@acme.io', subject: 'Lead', text: email });
  return Response.json({ ok: true });
}
