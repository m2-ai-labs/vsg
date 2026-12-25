import 'server-only';

export async function sendEmail(message: { to: string; subject: string; text: string }) {
  const response = await fetch(process.env.MAIL_API_URL!, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.MAIL_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ from: process.env.MAIL_FROM, ...message }),
  });

  if (!response.ok) throw new Error(`Mail provider returned ${response.status}`);
}
