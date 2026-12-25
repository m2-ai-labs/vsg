import { requireUser } from '@/lib/auth'
import type { Profile } from '@/lib/types'
import { ProfileForm } from './profile-form'

export default async function SettingsPage() {
  const { supabase, user } = await requireUser()

  const { data } = await supabase
    .from('profiles')
    .select('id, company_name, billing_email, address')
    .eq('id', user.id)
    .maybeSingle()

  const profile: Profile = data ?? {
    id: user.id,
    company_name: null,
    billing_email: null,
    address: null,
  }

  return (
    <>
      <h1>Company profile</h1>
      <ProfileForm profile={profile} />
    </>
  )
}
