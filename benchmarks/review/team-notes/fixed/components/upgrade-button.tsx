'use client'

import { useState } from 'react'

export function UpgradeButton({
  workspaceId,
  plan,
  priceId,
}: {
  workspaceId: string
  plan: string
  priceId: string
}) {
  const [pending, setPending] = useState(false)

  async function startCheckout() {
    setPending(true)
    const response = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspaceId, plan, priceId }),
    })
    if (!response.ok) {
      setPending(false)
      return
    }
    const { url } = await response.json()
    window.location.assign(url)
  }

  return (
    <button onClick={startCheckout} disabled={pending}>
      Upgrade
    </button>
  )
}
