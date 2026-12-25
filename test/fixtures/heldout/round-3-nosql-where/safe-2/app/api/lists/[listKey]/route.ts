import { db } from '@/lib/mongo';

export async function GET(_req: Request, { params }: { params: Promise<{ listKey: string }> }) {
  const { listKey } = await params;
  const list = await db.collection('lists').findOne({ key: listKey });
  return Response.json(list);
}
