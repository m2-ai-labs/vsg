import { db } from './db';
import { tasks } from './schema';

export async function clearFinishedTasks() {
  await db.delete(tasks);
}
