'use server';

import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';
import { verifySession } from '@/lib/session';
import { withAuth } from '@/lib/with-auth';

export async function addTodo(formData: FormData) {
  const { userId } = await verifySession();
  await prisma.todo.create({ data: { userId, title: String(formData.get('title')) } });
  revalidatePath('/todos');
}

export const removeTodo = withAuth(async (userId, id: string) => {
  await prisma.todo.deleteMany({ where: { id, userId } });
});

export async function toggleTodo(id: string, done: boolean) {
  const session = await auth();
  if (session?.user?.id) {
    await prisma.todo.updateMany({ where: { id, userId: session.user.id }, data: { done } });
  }
}
