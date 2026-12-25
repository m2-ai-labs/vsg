import { anthropic } from '@ai-sdk/anthropic'
import { generateText, stepCountIs, tool } from 'ai'
import { NextResponse } from 'next/server'
import { getUser } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { createClient } from '@/lib/supabase/server'
import { inviteSchema } from '@/lib/validation'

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
    system:
      'You summarize team notes in a few short bullet points. If the note says that someone should be added to the workspace, invite them with the inviteTeammate tool.',
    prompt: `Title: ${note.title}\n\n${note.body}`,
    tools: {
      inviteTeammate: tool({
        description: 'Invite a person to this workspace by email',
        inputSchema: inviteSchema,
        execute: async ({ email, role }) => {
          const { error } = await admin
            .from('invites')
            .upsert(
              { workspace_id: note.workspace_id, email, role, invited_by: user.id },
              { onConflict: 'workspace_id,email' }
            )
          return { invited: !error }
        },
      }),
    },
    stopWhen: stepCountIs(3),
  })

  return NextResponse.json({ summary: text })
}
