export async function validateSessionToken(token: string) {
  return { session: { token }, user: { id: '1' } };
}
