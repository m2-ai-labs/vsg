'use server';

import { cookies } from 'next/headers';
import { prisma } from '@/lib/prisma';

export async function clearCart(cartId: string) {
  const sid = (await cookies()).get('sid')?.value;
  if (!sid) throw new Error('No session');
  await prisma.cartItem.deleteMany({ where: { cartId } });
}
