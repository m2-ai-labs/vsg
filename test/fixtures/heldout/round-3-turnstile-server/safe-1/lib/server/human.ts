import 'server-only';

export async function assertHuman(token: string) {
  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: new URLSearchParams({ secret: process.env.TURNSTILE_SECRET_KEY!, response: token }),
  });
  const outcome = await res.json();
  if (!outcome.success) throw new Error('captcha failed');
}
