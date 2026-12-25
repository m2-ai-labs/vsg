'use client'

import { useState } from 'react'
import type { Profile } from '@/lib/types'
import { updateCompanyProfile } from './actions'

export function ProfileForm({ profile }: { profile: Profile }) {
  const [message, setMessage] = useState('')

  async function save(formData: FormData) {
    const result = await updateCompanyProfile(formData)
    setMessage(result.error ?? 'Saved.')
  }

  return (
    <form className="stack" action={save}>
      <input type="hidden" name="profileId" value={profile.id} />
      <label>
        Company name
        <input name="companyName" defaultValue={profile.company_name ?? ''} required />
      </label>
      <label>
        Billing email
        <input name="billingEmail" type="email" defaultValue={profile.billing_email ?? ''} />
      </label>
      <label>
        Address
        <textarea name="address" rows={3} defaultValue={profile.address ?? ''} />
      </label>
      <button type="submit">Save</button>
      {message ? <p role="status">{message}</p> : null}
    </form>
  )
}
