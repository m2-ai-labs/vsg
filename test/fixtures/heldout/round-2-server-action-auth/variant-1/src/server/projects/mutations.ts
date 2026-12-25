import { eq } from 'drizzle-orm';
import { db } from '@/db';
import { projects } from '@/db/schema';

export async function archive(id: string) {
  await db.update(projects).set({ archived: true }).where(eq(projects.id, id));
}
