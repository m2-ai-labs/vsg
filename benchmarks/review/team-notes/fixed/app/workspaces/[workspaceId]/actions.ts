'use server'

import { revalidatePath } from 'next/cache'
import { redirect } from 'next/navigation'
import { requireMember, requireRole } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { noteSchema, workspaceNameSchema } from '@/lib/validation'

export async function createNote(workspaceId: string, formData: FormData) {
  const { user, supabase } = await requireMember(workspaceId)
  const note = noteSchema.parse({ title: formData.get('title'), body: '' })

  const { data, error } = await supabase
    .from('notes')
    .insert({ ...note, workspace_id: workspaceId, author_id: user.id })
    .select('id')
    .single()
  if (error) throw new Error('Could not create the note')

  redirect(`/workspaces/${workspaceId}/notes/${data.id}`)
}

export async function renameWorkspace(workspaceId: string, formData: FormData) {
  await requireRole(workspaceId, ['owner', 'admin'])
  const name = workspaceNameSchema.parse(formData.get('name'))

  const { error } = await createAdminClient().from('workspaces').update({ name }).eq('id', workspaceId)
  if (error) throw new Error('Could not rename the workspace')

  revalidatePath(`/workspaces/${workspaceId}`)
}
