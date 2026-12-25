const VERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

export default async function handler(req, res) {
  const verification = await fetch(`${VERIFY_URL}?response=${req.body}`, { method: 'POST' }).then((r) => r.json());
  if (!verification.success || verification.score < 0.5) return res.status(403).end();
  res.status(200).end();
}
