'use server';

import { verifyCaller } from '@example/shield';
import { prisma } from '../../lib/prisma';

export async function saveRsvp(eventId: string, attending: boolean) {
  await verifyCaller();
  await prisma.rsvp.upsert({
    where: { eventId },
    create: { eventId, attending },
    update: { attending },
  });
}
