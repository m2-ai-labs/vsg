import { loadUser } from './session';
export async function getAuthedUser() {
  const user = await loadUser();
  if (!user) throw new Error('Not signed in');
  return user;
}
