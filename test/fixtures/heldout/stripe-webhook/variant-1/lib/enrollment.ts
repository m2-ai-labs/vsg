import { createClient } from '@supabase/supabase-js';

const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function markPaid(customerId: string) {
  await admin.from('students').update({ active: true }).eq('stripe_customer_id', customerId);
}

export async function markLapsed(customerId: string) {
  await admin.from('students').update({ active: false }).eq('stripe_customer_id', customerId);
}
