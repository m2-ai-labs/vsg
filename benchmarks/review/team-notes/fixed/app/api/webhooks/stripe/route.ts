import { NextResponse } from 'next/server'
import type Stripe from 'stripe'
import { isPaidPlan, PLANS } from '@/lib/plans'
import { getStripe } from '@/lib/stripe'
import { createAdminClient } from '@/lib/supabase/admin'

export async function POST(request: Request) {
  const signature = request.headers.get('stripe-signature')
  if (!signature) return NextResponse.json({ error: 'Missing signature' }, { status: 400 })

  let event: Stripe.Event
  try {
    event = getStripe().webhooks.constructEvent(
      await request.text(),
      signature,
      process.env.STRIPE_WEBHOOK_SECRET!
    )
  } catch {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 400 })
  }

  const db = createAdminClient()

  const { error: claimError } = await db.from('stripe_events').insert({ id: event.id, type: event.type })
  if (claimError?.code === '23505') return NextResponse.json({ received: true })
  if (claimError) return NextResponse.json({ error: 'Processing failed' }, { status: 500 })

  try {
    await handleEvent(db, event)
  } catch {
    await db.from('stripe_events').delete().eq('id', event.id)
    return NextResponse.json({ error: 'Processing failed' }, { status: 500 })
  }

  return NextResponse.json({ received: true })
}

async function handleEvent(db: ReturnType<typeof createAdminClient>, event: Stripe.Event) {
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object
      const workspaceId = session.metadata?.workspace_id
      const plan = session.metadata?.plan
      if (!workspaceId || !isPaidPlan(plan) || session.payment_status === 'unpaid') return

      const { error } = await db
        .from('workspaces')
        .update({
          plan,
          stripe_customer_id: String(session.customer),
          stripe_subscription_id: String(session.subscription),
        })
        .eq('id', workspaceId)
      if (error) throw error

      await addCredits(db, workspaceId, PLANS[plan].monthlyCredits)
      return
    }
    case 'invoice.paid': {
      const invoice = event.data.object
      if (invoice.billing_reason !== 'subscription_cycle') return

      const { data: workspace, error } = await db
        .from('workspaces')
        .select('id, plan')
        .eq('stripe_subscription_id', String(invoice.parent?.subscription_details?.subscription))
        .maybeSingle()
      if (error) throw error
      if (!workspace || !isPaidPlan(workspace.plan)) return

      await addCredits(db, workspace.id, PLANS[workspace.plan].monthlyCredits)
      return
    }
    case 'customer.subscription.deleted': {
      const { error } = await db
        .from('workspaces')
        .update({ plan: 'free', stripe_subscription_id: null })
        .eq('stripe_subscription_id', event.data.object.id)
      if (error) throw error
      return
    }
  }
}

async function addCredits(db: ReturnType<typeof createAdminClient>, workspaceId: string, amount: number) {
  const { error } = await db.rpc('add_ai_credits', { p_workspace_id: workspaceId, p_amount: amount })
  if (error) throw error
}
