import { notFound, redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import type { Role } from '@/lib/types'

export async function getUser() {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  return user
}

export async function requireUser() {
  const user = await getUser()
  if (!user) redirect('/login')
  return user
}

export async function requireMember(workspaceId: string) {
  const user = await requireUser()
  const supabase = await createClient()

  const { data: membership } = await supabase
    .from('workspace_members')
    .select('role')
    .eq('workspace_id', workspaceId)
    .eq('user_id', user.id)
    .maybeSingle()

  if (!membership) notFound()

  return { user, role: membership.role as Role, supabase }
}

export async function requireRole(workspaceId: string, allowed: Role[]) {
  const member = await requireMember(workspaceId)
  if (!allowed.includes(member.role)) {
    throw new Error('You do not have permission to do that')
  }
  return member
}
