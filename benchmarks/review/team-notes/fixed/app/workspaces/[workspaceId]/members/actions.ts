'use server'

import { revalidatePath } from 'next/cache'
import { requireRole } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { inviteSchema, roleSchema } from '@/lib/validation'

export async function inviteMember(workspaceId: string, formData: FormData) {
  const { user } = await requireRole(workspaceId, ['owner', 'admin'])
  const invite = inviteSchema.parse({ email: formData.get('email'), role: formData.get('role') })

  const { error } = await createAdminClient()
    .from('invites')
    .upsert(
      { ...invite, workspace_id: workspaceId, invited_by: user.id },
      { onConflict: 'workspace_id,email' }
    )
  if (error) throw new Error('Could not send the invite')

  revalidatePath(`/workspaces/${workspaceId}/members`)
}

export async function revokeInvite(workspaceId: string, inviteId: string) {
  await requireRole(workspaceId, ['owner', 'admin'])

  const { error } = await createAdminClient()
    .from('invites')
    .delete()
    .eq('id', inviteId)
    .eq('workspace_id', workspaceId)
  if (error) throw new Error('Could not revoke the invite')

  revalidatePath(`/workspaces/${workspaceId}/members`)
}

export async function changeRole(workspaceId: string, memberId: string, formData: FormData) {
  await requireRole(workspaceId, ['owner'])
  const role = roleSchema.parse(formData.get('role'))

  const { error } = await createAdminClient()
    .from('workspace_members')
    .update({ role })
    .eq('workspace_id', workspaceId)
    .eq('user_id', memberId)
    .neq('role', 'owner')
  if (error) throw new Error('Could not change the role')

  revalidatePath(`/workspaces/${workspaceId}/members`)
}

export async function removeMember(workspaceId: string, memberId: string) {
  await requireRole(workspaceId, ['owner', 'admin'])

  const { error } = await createAdminClient()
    .from('workspace_members')
    .delete()
    .eq('workspace_id', workspaceId)
    .eq('user_id', memberId)
    .neq('role', 'owner')
  if (error) throw new Error('Could not remove the member')

  revalidatePath(`/workspaces/${workspaceId}/members`)
}
