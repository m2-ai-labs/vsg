import { anthropic } from '@ai-sdk/anthropic'
import { generateText } from 'ai'
import { NextResponse } from 'next/server'
import { getUser } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { createClient } from '@/lib/supabase/server'

export async function POST(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { id } = await params
  const supabase = await createClient()
  const { data: note } = await supabase
    .from('notes')
    .select('workspace_id, title, body')
    .eq('id', id)
    .maybeSingle()
  if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  const admin = createAdminClient()
  const { data: allowed } = await admin.rpc('consume_ai_credit', { p_workspace_id: note.workspace_id })
  if (!allowed) {
    return NextResponse.json({ error: 'No AI summaries left on this plan' }, { status: 402 })
  }

  const { text } = await generateText({
    model: anthropic('claude-haiku-4-5'),
    maxOutputTokens: 500,
    system: 'You summarize team notes in a few short bullet points.',
    prompt: `Title: ${note.title}\n\n${note.body}`,
  })

  return NextResponse.json({ summary: text })
}
