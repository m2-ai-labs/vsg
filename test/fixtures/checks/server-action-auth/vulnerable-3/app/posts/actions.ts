'use server';
import { database } from '@/lib/drizzle';
import { posts } from '@/lib/schema';

export async function deletePost(id: number) {
  await database.delete(posts).where(eq(posts.id, id));
}
