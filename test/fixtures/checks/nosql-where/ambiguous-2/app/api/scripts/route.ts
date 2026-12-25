import { db } from '@/lib/db';
import { loadRule } from 'rule-store';

export async function GET() {
  const rule = await loadRule('active');
  return Response.json(await db.collection('jobs').find({ $where: rule }).toArray());
}
