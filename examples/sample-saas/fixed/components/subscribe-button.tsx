'use client'

import { useState } from 'react'

export function SubscribeButton() {
  const [pending, setPending] = useState(false)
  const [failed, setFailed] = useState(false)

  async function subscribe() {
    setPending(true)
    setFailed(false)

    const response = await fetch('/api/checkout', { method: 'POST' })
    if (!response.ok) {
      setPending(false)
      setFailed(true)
      return
    }

    const { url } = (await response.json()) as { url: string }
    window.location.assign(url)
  }

  return (
    <div>
      <button type="button" onClick={subscribe} disabled={pending}>
        {pending ? 'Redirecting...' : 'Subscribe'}
      </button>
      {failed ? <p role="alert">Checkout could not start. Please try again.</p> : null}
    </div>
  )
}
