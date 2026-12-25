'use server';
import { prisma } from '@/lib/db';

export async function acceptInvite(token: string, email: string) {
  const invite = await prisma.invite.findUnique({ where: { token } });
  if (!invite) throw new Error('bad invite');
  await prisma.member.create({ data: { email, teamId: invite.teamId } });
}
