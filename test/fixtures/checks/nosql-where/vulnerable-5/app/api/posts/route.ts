import { prisma } from '@/lib/prisma';

export async function POST(request: Request) {
  const body = await request.json();
  const posts = await prisma.post.findMany({ where: { ...body } });
  return Response.json(posts);
}
