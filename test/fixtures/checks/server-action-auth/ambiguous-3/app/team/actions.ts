'use server';
import { prisma } from '@/lib/db';
import { actionClient } from '@/lib/safe-action';

export const deleteTeam = actionClient.action(async ({ parsedInput }) => {
  await prisma.team.delete({ where: { id: parsedInput.id } });
});
