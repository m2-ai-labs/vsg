'use server';

import { eq } from 'drizzle-orm';
import { db } from '@/lib/db';
import { tasks } from '@/lib/schema';
import { loadViewer } from '@/lib/session';

export async function addTask(title: string) {
  const viewer = await loadViewer();
  await db.insert(tasks).values({ title, ownerId: viewer.id });
}

export async function finishTask(id: number) {
  const viewer = await loadViewer();
  await db.update(tasks).set({ done: true }).where(eq(tasks.id, id));
  return viewer.id;
}
