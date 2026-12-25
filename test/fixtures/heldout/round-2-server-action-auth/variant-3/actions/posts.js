'use server';

import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { createSafeAction } from '../lib/create-safe-action';

export const removePost = createSafeAction(z.object({ id: z.string() }), async ({ id }) => {
  await prisma.post.delete({ where: { id } });
  return { ok: true };
});
