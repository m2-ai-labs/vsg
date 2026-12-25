import { getServerSession } from 'next-auth';
import { prisma } from '@/lib/db';

export default async function handler(req, res) {
  if (req.method === 'POST') {
    const session = await getServerSession(req, res, {});
    if (!session) return res.status(401).end();
    await prisma.item.create({ data: req.body });
    return res.status(201).end();
  }
  if (req.method === 'DELETE') {
    await prisma.item.delete({ where: { id: req.query.id } });
    return res.status(204).end();
  }
  res.status(405).end();
}
