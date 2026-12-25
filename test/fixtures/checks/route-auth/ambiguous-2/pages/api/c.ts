import { prisma } from '@/lib/db';

export default async function handler(req, res) {
  const jobs = { sweep: async () => { await prisma.thing.deleteMany(); } };
  await jobs[req.query.job]();
  res.end();
}
