import { auth } from '@/auth';

export function withAuth<A extends unknown[]>(fn: (userId: string, ...args: A) => Promise<void>) {
  return async (...args: A) => {
    const session = await auth();
    if (!session?.user?.id) throw new Error('Unauthorized');
    await fn(session.user.id, ...args);
  };
}
