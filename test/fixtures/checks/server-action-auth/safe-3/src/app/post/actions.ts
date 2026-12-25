'use server';
import { getServerAuthSession } from '~/server/auth';
import { db } from '~/server/db';

export async function createPost(title: string) {
  const session = await getServerAuthSession();
  if (!session) throw new Error('UNAUTHORIZED');
  await db.post.create({ data: { title, authorId: session.user.id } });
}
