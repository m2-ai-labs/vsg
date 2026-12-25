import { notFound } from 'next/navigation'
import { UpgradeButton } from '@/components/upgrade-button'
import { requireMember } from '@/lib/auth'
import { PLANS, type PaidPlan } from '@/lib/plans'

export default async function BillingPage({ params }: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await params
  const { role, supabase } = await requireMember(workspaceId)
  if (role !== 'owner') notFound()

  const { data: workspace } = await supabase
    .from('workspaces')
    .select('plan, ai_credits')
    .eq('id', workspaceId)
    .single()

  return (
    <main>
      <h1>Billing</h1>
      <p>
        Current plan: {workspace?.plan}. AI summaries left: {workspace?.ai_credits}.
      </p>
      {workspace?.plan === 'free' &&
        (Object.keys(PLANS) as PaidPlan[]).map((plan) => (
          <div key={plan}>
            <h2>{PLANS[plan].label}</h2>
            <p>{PLANS[plan].monthlyCredits} AI summaries each month.</p>
            <UpgradeButton workspaceId={workspaceId} plan={plan} priceId={PLANS[plan].priceId()} />
          </div>
        ))}
    </main>
  )
}
