import { db } from '@/lib/db';

export async function GET(request: Request) {
  const name = new URL(request.url).searchParams.get('name');
  const rows = await db.collection('people').find({ $where: `this.name == '${name}'` }).toArray();
  return Response.json(rows);
}
