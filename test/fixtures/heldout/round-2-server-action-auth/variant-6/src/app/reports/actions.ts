'use server';

import { headers } from 'next/headers';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/prisma';

async function resetCounters() {
  await prisma.counter.updateMany({ data: { value: 0 } });
}

export async function searchReports(q: string) {
  return prisma.report.findMany({ where: { title: { contains: q } } });
}

export async function createReport(title: string) {
  const session = await auth.api.getSession({ headers: await headers() });
  if (!session) return { error: 'Sign in first' };
  await prisma.report.create({ data: { title, ownerId: session.user.id } });
  return { error: null };
}
