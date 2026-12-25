import { randomUUID } from 'node:crypto'
import { NextResponse } from 'next/server'
import { getUser } from '@/lib/auth'
import { createClient } from '@/lib/supabase/server'

const MAX_BYTES = 5 * 1024 * 1024
const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'application/pdf', 'text/plain']

export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { id } = await params
  const supabase = await createClient()
  const { data: note } = await supabase.from('notes').select('id, workspace_id').eq('id', id).maybeSingle()
  if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  const file = (await request.formData()).get('file')
  if (!(file instanceof File) || file.size === 0 || file.size > MAX_BYTES) {
    return NextResponse.json({ error: 'Choose a file up to 5 MB' }, { status: 400 })
  }
  if (!ALLOWED_TYPES.includes(file.type)) {
    return NextResponse.json({ error: 'That file type is not supported' }, { status: 400 })
  }

  const safeName = file.name.replace(/[^A-Za-z0-9._-]/g, '_').slice(-100)
  const path = `${note.workspace_id}/${note.id}/${randomUUID()}-${safeName}`

  const { error: uploadError } = await supabase.storage
    .from('attachments')
    .upload(path, file, { contentType: file.type })
  if (uploadError) return NextResponse.json({ error: 'Upload failed' }, { status: 500 })

  const { error } = await supabase.from('attachments').insert({
    note_id: note.id,
    workspace_id: note.workspace_id,
    uploaded_by: user.id,
    path,
    file_name: safeName,
    size_bytes: file.size,
  })
  if (error) return NextResponse.json({ error: 'Upload failed' }, { status: 500 })

  return NextResponse.json({ ok: true })
}
