'use client'

import { useState } from 'react'

export function NoteEditor({
  noteId,
  initialTitle,
  initialBody,
}: {
  noteId: string
  initialTitle: string
  initialBody: string
}) {
  const [title, setTitle] = useState(initialTitle)
  const [body, setBody] = useState(initialBody)
  const [status, setStatus] = useState('')

  async function save() {
    setStatus('Saving...')
    const response = await fetch(`/api/notes/${noteId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, body }),
    })
    setStatus(response.ok ? 'Saved' : 'Could not save')
  }

  return (
    <section>
      <input value={title} onChange={(event) => setTitle(event.target.value)} maxLength={200} />
      <textarea value={body} onChange={(event) => setBody(event.target.value)} maxLength={20000} />
      <button onClick={save}>Save</button> <span>{status}</span>
    </section>
  )
}
