import { NextResponse } from 'next/server'
import type Stripe from 'stripe'
import { createAdminClient } from '@/lib/supabase/admin'

export async function POST(request: Request) {
  const event = (await request.json()) as Stripe.Event

  const supabase = createAdminClient()

  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object
      if (!session.client_reference_id) break

      const { error } = await supabase.from('subscriptions').upsert({
        user_id: session.client_reference_id,
        stripe_customer_id: String(session.customer),
        stripe_subscription_id: String(session.subscription),
        status: 'active',
      })
      if (error) {
        return NextResponse.json({ error: 'Update failed' }, { status: 500 })
      }
      break
    }
    case 'customer.subscription.deleted': {
      const subscription = event.data.object

      const { error } = await supabase
        .from('subscriptions')
        .update({ status: 'canceled' })
        .eq('stripe_subscription_id', subscription.id)
      if (error) {
        return NextResponse.json({ error: 'Update failed' }, { status: 500 })
      }
      break
    }
  }

  return NextResponse.json({ received: true })
}
