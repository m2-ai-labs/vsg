'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { requireUser } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { workspaceNameSchema } from '@/lib/validation'

export async function createWorkspace(formData: FormData) {
  const user = await requireUser()
  const name = workspaceNameSchema.parse(formData.get('name'))
  const admin = createAdminClient()

  const { data: workspace, error } = await admin
    .from('workspaces')
    .insert({ name })
    .select('id')
    .single()
  if (error) throw new Error('Could not create the workspace')

  const { error: memberError } = await admin
    .from('workspace_members')
    .insert({ workspace_id: workspace.id, user_id: user.id, role: 'owner' })
  if (memberError) throw new Error('Could not create the workspace')

  redirect(`/workspaces/${workspace.id}`)
}

export async function acceptInvite(inviteId: string) {
  const user = await requireUser()
  if (!user.email || !user.email_confirmed_at) throw new Error('Confirm your email first')
  const admin = createAdminClient()

  const { data: invite } = await admin
    .from('invites')
    .select('id, workspace_id, role')
    .eq('id', inviteId)
    .eq('email', user.email.toLowerCase())
    .maybeSingle()
  if (!invite) throw new Error('Invite not found')

  const { error } = await admin
    .from('workspace_members')
    .upsert(
      { workspace_id: invite.workspace_id, user_id: user.id, role: invite.role },
      { onConflict: 'workspace_id,user_id', ignoreDuplicates: true }
    )
  if (error) throw new Error('Could not join the workspace')

  await admin.from('invites').delete().eq('id', invite.id)
  revalidatePath('/dashboard')
}
