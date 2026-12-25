import { NextResponse } from 'next/server';
import type Stripe from 'stripe';
import { stripeClient } from '@/lib/stripe';
import { adminDb } from '@/lib/supabase/admin';

export async function POST(request: Request) {
  const rawBody = await request.text();
  const signature = request.headers.get('stripe-signature');
  if (!signature) return NextResponse.json({ error: 'Missing signature' }, { status: 400 });

  let event: Stripe.Event;
  try {
    event = stripeClient().webhooks.constructEvent(rawBody, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 400 });
  }

  if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
    const session = event.data.object;
    const appointmentId = session.metadata?.appointment_id;

    if (appointmentId && session.payment_status === 'paid') {
      const db = adminDb();
      const paid = await db.from('appointments').update({ deposit_status: 'paid' }).eq('id', appointmentId);
      const confirmed = await db
        .from('appointments')
        .update({ status: 'confirmed' })
        .eq('id', appointmentId)
        .eq('status', 'pending');

      if (paid.error || confirmed.error) {
        return NextResponse.json({ error: 'Could not record payment' }, { status: 500 });
      }
    }
  }

  return NextResponse.json({ received: true });
}
