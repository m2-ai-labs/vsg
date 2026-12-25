export function requireRole(session, requiredRole) {
  if (!session || session.role !== requiredRole) {
    throw new Error('Insufficient permissions');
  }
}
