'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'

export async function updateCompanyProfile(formData: FormData) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()

  if (!user) {
    return { error: 'You must be signed in.' }
  }

  const { error } = await supabase
    .from('profiles')
    .update({
      company_name: String(formData.get('companyName') ?? ''),
      billing_email: String(formData.get('billingEmail') ?? ''),
      address: String(formData.get('address') ?? ''),
    })
    .eq('id', user.id)

  if (error) {
    return { error: 'Could not save your profile.' }
  }

  revalidatePath('/settings')
  return { error: null }
}
