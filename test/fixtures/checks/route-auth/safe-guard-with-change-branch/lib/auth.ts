import { db } from './db';
import { checkFormToken } from './csrf';
import { Refused } from './errors';
export async function requireUser(req?: Request, mutation = false) {
  if (req && mutation) { const c = await checkFormToken(req); if (!c.ok) throw new Refused(403); }
  const { data } = await db.auth.getUser();
  if (!data.user) throw new Refused(401);
  return data.user;
}
