import { getServerSession } from 'next-auth/next';
import { prisma } from '../../../lib/prisma';
import { authOptions } from '../../../lib/auth-options';

export default async function handler(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const booking = await prisma.booking.create({ data: req.body });
  res.status(201).json(booking);
}
