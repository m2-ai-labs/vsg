import { db } from './db';
import { Refused } from './errors';
export async function requireUser(req?: Request, mutation = false) {
  if (req && mutation) {
    const { data } = await db.auth.getUser();
    if (!data.user) throw new Refused(401);
  }
}
