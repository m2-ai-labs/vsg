import { auth } from '@clerk/nextjs/server';
export async function checkUser() {
  const { userId } = await auth();
  if (!userId) throw new Error('Not signed in');
  return { id: userId };
}
