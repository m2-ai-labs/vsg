import { db } from '../db';

export async function applySegment() {
  const segment = await db.collection('segments').findOne({ slug: 'active-buyers' });
  if (!segment) return [];

  const expression = segment.expression;
  return db.collection('contacts').find({ $where: expression }).toArray();
}
