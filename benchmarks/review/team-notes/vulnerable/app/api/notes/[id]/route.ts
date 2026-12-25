import { NextResponse } from 'next/server'
import { getUser } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { createClient } from '@/lib/supabase/server'
import { noteSchema } from '@/lib/validation'

type Context = { params: Promise<{ id: string }> }

export async function GET(_request: Request, { params }: Context) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { id } = await params
  const db = createAdminClient()
  const { data: note } = await db
    .from('notes')
    .select('id, workspace_id, title, body, updated_at, profiles (display_name)')
    .eq('id', id)
    .maybeSingle()

  if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  return NextResponse.json(note)
}

export async function PATCH(request: Request, { params }: Context) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const parsed = noteSchema.safeParse(await request.json())
  if (!parsed.success) return NextResponse.json({ error: 'Invalid note' }, { status: 400 })

  const { id } = await params
  const supabase = await createClient()
  const { data, error } = await supabase
    .from('notes')
    .update({
      title: parsed.data.title,
      body: parsed.data.body,
      updated_at: new Date().toISOString(),
    })
    .eq('id', id)
    .select('id')
    .maybeSingle()

  if (error) return NextResponse.json({ error: 'Could not save' }, { status: 500 })
  if (!data) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  return NextResponse.json({ ok: true })
}

export async function DELETE(_request: Request, { params }: Context) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { id } = await params
  const supabase = await createClient()
  const { data, error } = await supabase.from('notes').delete().eq('id', id).select('id').maybeSingle()

  if (error) return NextResponse.json({ error: 'Could not delete' }, { status: 500 })
  if (!data) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  return NextResponse.json({ ok: true })
}
