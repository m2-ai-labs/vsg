import { prisma } from './prisma';

export async function computeTotal(productId: string, quantity: number) {
  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  return product.priceCents * quantity;
}
