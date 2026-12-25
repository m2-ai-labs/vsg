'use client'

import { useRouter } from 'next/navigation'
import { useState } from 'react'
import type { Attachment } from '@/lib/types'

export function AttachmentList({ noteId, attachments }: { noteId: string; attachments: Attachment[] }) {
  const router = useRouter()
  const [error, setError] = useState('')

  async function upload(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    const form = new FormData()
    form.set('file', file)
    const response = await fetch(`/api/notes/${noteId}/attachments`, { method: 'POST', body: form })
    if (!response.ok) {
      setError((await response.json()).error)
      return
    }
    setError('')
    router.refresh()
  }

  return (
    <section>
      <h2>Files</h2>
      <ul>
        {attachments.map((attachment) => (
          <li key={attachment.id}>
            <a href={`/api/attachments/${attachment.id}`}>{attachment.file_name}</a>{' '}
            ({Math.ceil(attachment.size_bytes / 1024)} KB)
          </li>
        ))}
      </ul>
      <input type="file" accept=".png,.jpg,.jpeg,.pdf,.txt" onChange={upload} />
      {error && <p>{error}</p>}
    </section>
  )
}
