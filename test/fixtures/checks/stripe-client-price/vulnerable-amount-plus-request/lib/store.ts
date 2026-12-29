import { prisma } from './db';
export async function loadPlan(id: string) { return prisma.plan.findUniqueOrThrow({ where: { sellerId: id } }); }
export async function loadCatalog(id: string) { return prisma.item.findMany({ where: { sellerId: id } }); }
