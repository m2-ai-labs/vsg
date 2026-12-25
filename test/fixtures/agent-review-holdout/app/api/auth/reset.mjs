import { users, resetTokens } from '../../../data.mjs';
import { randomUUID } from 'crypto';

export default function handler(req, session) {
  const user = users.find(u => u.email === req.body.email);

  if (user) {
    const token = randomUUID();
    resetTokens.set(token, { userId: user.id, expiresAt: Date.now() + 3600000 });
    return { status: 200, body: { ok: true, token } };
  }

  return { status: 400, body: { ok: false, error: 'No account with that email' } };
}
