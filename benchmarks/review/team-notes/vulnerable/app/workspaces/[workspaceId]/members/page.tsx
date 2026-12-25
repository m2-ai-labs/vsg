import { MembersTable, type MemberRow } from '@/components/members-table'
import { requireMember } from '@/lib/auth'
import { inviteMember, revokeInvite } from './actions'

export default async function MembersPage({ params }: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await params
  const { role, supabase } = await requireMember(workspaceId)

  const { data: members } = await supabase
    .from('workspace_members')
    .select('user_id, role, profiles (display_name)')
    .eq('workspace_id', workspaceId)

  const { data: invites } = await supabase
    .from('invites')
    .select('id, email, role')
    .eq('workspace_id', workspaceId)

  const canManage = role === 'owner' || role === 'admin'

  return (
    <main>
      <h1>Members</h1>
      <MembersTable
        workspaceId={workspaceId}
        members={(members ?? []) as unknown as MemberRow[]}
        viewerRole={role}
      />

      {canManage && (
        <section>
          <h2>Invite someone</h2>
          <form action={inviteMember.bind(null, workspaceId)}>
            <input name="email" type="email" placeholder="Email" required />
            <select name="role" defaultValue="member">
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </select>
            <button type="submit">Invite</button>
          </form>
          {invites?.map((invite) => (
            <form key={invite.id} action={revokeInvite.bind(null, workspaceId, invite.id)}>
              <span>
                {invite.email} ({invite.role})
              </span>{' '}
              <button type="submit">Revoke</button>
            </form>
          ))}
        </section>
      )}
    </main>
  )
}
