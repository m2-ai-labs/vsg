import { InvoiceTable } from '@/components/invoice-table'
import { SubscribeButton } from '@/components/subscribe-button'
import { requireUser } from '@/lib/auth'
import type { Invoice } from '@/lib/types'

export default async function DashboardPage() {
  const { supabase, user } = await requireUser()

  const { data: invoices } = await supabase
    .from('invoices')
    .select('*')
    .eq('user_id', user.id)
    .order('created_at', { ascending: false })

  const { data: subscription } = await supabase
    .from('subscriptions')
    .select('status')
    .eq('user_id', user.id)
    .maybeSingle()

  return (
    <>
      <h1>Invoices</h1>
      {subscription?.status === 'active' ? <p>Your subscription is active.</p> : <SubscribeButton />}
      <InvoiceTable invoices={(invoices ?? []) as Invoice[]} />
    </>
  )
}
