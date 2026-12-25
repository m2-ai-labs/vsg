// Session helpers. A session is { userId, orgId, role } or null.
export const json = (status, body) => ({ status, body });

export function requireSession(session) {
  return session ? null : json(401, { error: 'sign in required' });
}

/** Returns an error response unless the session has one of the allowed roles. */
export function requireRole(session, ...roles) {
  const missing = requireSession(session);
  if (missing) return missing;
  return roles.includes(session.role) ? null : json(403, { error: 'forbidden' });
}
