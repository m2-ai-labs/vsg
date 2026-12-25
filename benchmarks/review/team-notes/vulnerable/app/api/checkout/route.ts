import { NextResponse } from 'next/server'
import { getUser, requireRole } from '@/lib/auth'
import { isPaidPlan } from '@/lib/plans'
import { getStripe } from '@/lib/stripe'
import { createAdminClient } from '@/lib/supabase/admin'

export async function POST(request: Request) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { workspaceId, plan, priceId } = await request.json()
  if (typeof workspaceId !== 'string' || !isPaidPlan(plan) || typeof priceId !== 'string') {
    return NextResponse.json({ error: 'Invalid request' }, { status: 400 })
  }

  await requireRole(workspaceId, ['owner'])

  const { data: workspace } = await createAdminClient()
    .from('workspaces')
    .select('stripe_customer_id, stripe_subscription_id')
    .eq('id', workspaceId)
    .single()
  if (workspace?.stripe_subscription_id) {
    return NextResponse.json({ error: 'This workspace already has a plan' }, { status: 409 })
  }

  const appUrl = process.env.NEXT_PUBLIC_APP_URL!
  const session = await getStripe().checkout.sessions.create({
    mode: 'subscription',
    payment_method_types: ['card'],
    line_items: [{ price: priceId, quantity: 1 }],
    ...(workspace?.stripe_customer_id
      ? { customer: workspace.stripe_customer_id }
      : { customer_email: user.email }),
    metadata: { workspace_id: workspaceId, plan },
    success_url: `${appUrl}/workspaces/${workspaceId}/billing`,
    cancel_url: `${appUrl}/workspaces/${workspaceId}/billing`,
  })

  return NextResponse.json({ url: session.url })
}
