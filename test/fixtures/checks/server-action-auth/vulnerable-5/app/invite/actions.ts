'use server';
import { Resend } from 'resend';

export async function sendInvite(email: string) {
  const resend = new Resend(process.env.RESEND_API_KEY);
  await resend.emails.send({ from: 'team@example.com', to: email, subject: 'Join us', html: '<p>Join</p>' });
}
