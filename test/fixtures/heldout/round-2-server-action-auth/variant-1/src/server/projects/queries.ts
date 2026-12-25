import { eq } from 'drizzle-orm';
import { db } from '@/db';
import { projects, users } from '@/db/schema';

export async function findUser(id: string) {
  const [row] = await db.select().from(users).where(eq(users.id, id));
  return row;
}

export async function allProjects() {
  return db.select().from(projects);
}
