'use server';
import { prisma } from '@/lib/db';
import { authActionClient } from '@/lib/safe-action';

export const rename = authActionClient.action(async ({ ctx, parsedInput }) => {
  await prisma.user.update({ where: { id: ctx.userId }, data: { name: parsedInput.name } });
});
