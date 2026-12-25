'use server';
import { prisma } from '@/lib/db';
import { createSafeAction } from 'some-actions';

export const removeItem = createSafeAction(async (id: string) => {
  await prisma.item.delete({ where: { id } });
});
