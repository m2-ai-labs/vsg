'use server';
import { prisma } from '@/lib/db';

export async function sendContact(body: string) {
  await prisma.contactMessage.create({ data: { body } });
}
