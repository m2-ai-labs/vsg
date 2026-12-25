import { NextResponse } from 'next/server';
import { grantPro } from '../../../../../lib/billing';

export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === 'checkout.session.completed') {
    await grantPro(event.data.object.client_reference_id);
  }
  return NextResponse.json({ received: true });
}
