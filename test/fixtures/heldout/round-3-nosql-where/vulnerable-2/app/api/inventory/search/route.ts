import { NextRequest, NextResponse } from 'next/server';
import { inventory } from '@/lib/mongo';

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const label = searchParams.get('label') ?? '';
  const minimum = 1;

  const clause = `this.quantity >= ${minimum} && this.label.toLowerCase().includes('${label}')`;

  const items = await inventory().find({ $where: clause }).limit(50).toArray();
  return NextResponse.json({ items });
}
