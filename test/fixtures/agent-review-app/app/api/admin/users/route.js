import { json, requireRole } from '../../../../lib/auth.js';
import { users } from '../../../../lib/db.js';

// GET /api/admin/users: administrators only
export async function GET(_request, session) {
  const denied = requireRole(session, 'admin');
  if (denied) return denied;
  return json(200, users.filter((u) => u.orgId === session.orgId));
}
