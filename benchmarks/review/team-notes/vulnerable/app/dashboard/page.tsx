import Link from 'next/link'
import { requireUser } from '@/lib/auth'
import { createAdminClient } from '@/lib/supabase/admin'
import { createClient } from '@/lib/supabase/server'
import { acceptInvite, createWorkspace } from './actions'

export default async function DashboardPage() {
  const user = await requireUser()
  const supabase = await createClient()

  const { data: memberships } = await supabase
    .from('workspace_members')
    .select('role, workspaces (id, name)')
    .eq('user_id', user.id)

  const { data: invites } = await createAdminClient()
    .from('invites')
    .select('id, role, workspaces (name)')
    .eq('email', user.email?.toLowerCase() ?? '')

  return (
    <main>
      <h1>Your workspaces</h1>
      <ul>
        {memberships?.map((membership) => {
          const workspace = membership.workspaces as unknown as { id: string; name: string }
          return (
            <li key={workspace.id}>
              <Link href={`/workspaces/${workspace.id}`}>{workspace.name}</Link> ({membership.role})
            </li>
          )
        })}
      </ul>

      {invites && invites.length > 0 && (
        <section>
          <h2>Invitations</h2>
          {invites.map((invite) => (
            <form key={invite.id} action={acceptInvite.bind(null, invite.id)}>
              <span>
                {(invite.workspaces as unknown as { name: string }).name} as {invite.role}
              </span>{' '}
              <button type="submit">Join</button>
            </form>
          ))}
        </section>
      )}

      <form action={createWorkspace}>
        <input name="name" placeholder="New workspace name" maxLength={80} required />
        <button type="submit">Create workspace</button>
      </form>
    </main>
  )
}
