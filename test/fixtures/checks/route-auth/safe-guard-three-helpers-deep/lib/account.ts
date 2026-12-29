import { db } from './db';
export async function currentAccount() {
  const { data } = await db.auth.getUser();
  if (!data.user) throw new Error('signed out');
  return data.user;
}
