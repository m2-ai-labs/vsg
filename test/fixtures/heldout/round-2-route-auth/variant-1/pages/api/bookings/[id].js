import { getServerSession } from 'next-auth/next';
import { prisma } from '../../../lib/prisma';
import { authOptions } from '../../../lib/auth-options';

export default async function handler(req, res) {
  const { id } = req.query;
  if (req.method === 'DELETE') {
    await prisma.booking.delete({ where: { id } });
    return res.status(204).end();
  }
  if (req.method === 'PATCH') {
    const session = await getServerSession(req, res, authOptions);
    if (!session) return res.status(401).end();
    await prisma.booking.update({ where: { id }, data: req.body });
    return res.status(200).end();
  }
  res.status(405).end();
}
