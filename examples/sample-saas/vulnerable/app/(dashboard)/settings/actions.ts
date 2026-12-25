'use server'

import { revalidatePath } from 'next/cache'
import { createAdminClient } from '@/lib/supabase/admin'

export async function updateCompanyProfile(formData: FormData) {
  const supabase = createAdminClient()
  const profileId = String(formData.get('profileId') ?? '')

  const { error } = await supabase
    .from('profiles')
    .update({
      company_name: String(formData.get('companyName') ?? ''),
      billing_email: String(formData.get('billingEmail') ?? ''),
      address: String(formData.get('address') ?? ''),
    })
    .eq('id', profileId)

  if (error) {
    return { error: 'Could not save your profile.' }
  }

  revalidatePath('/settings')
  return { error: null }
}
