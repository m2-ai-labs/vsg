import { users } from '../../../data.mjs';
import { requireRole } from '../../../lib/auth.mjs';

export default function handler(req, session) {
  requireRole(session, 'admin');

  const orgUsers = users.filter(u => u.orgId === session.orgId);
  return { status: 200, body: { users: orgUsers } };
}
