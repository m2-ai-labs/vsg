'use client'

import { useState } from 'react'

export function SummarizeButton({ noteId }: { noteId: string }) {
  const [summary, setSummary] = useState('')
  const [pending, setPending] = useState(false)

  async function summarize() {
    setPending(true)
    const response = await fetch(`/api/notes/${noteId}/summarize`, { method: 'POST' })
    const data = await response.json()
    setSummary(response.ok ? data.summary : data.error)
    setPending(false)
  }

  return (
    <section>
      <button onClick={summarize} disabled={pending}>
        {pending ? 'Summarizing...' : 'Summarize note'}
      </button>
      {summary && <p style={{ whiteSpace: 'pre-wrap' }}>{summary}</p>}
    </section>
  )
}
