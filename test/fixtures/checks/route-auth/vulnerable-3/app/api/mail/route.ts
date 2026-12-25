import { Resend } from 'resend';
const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(request: Request) {
  const { to, html } = await request.json();
  await resend.emails.send({ from: 'app@example.com', to, subject: 'Hello', html });
  return Response.json({ ok: true });
}
