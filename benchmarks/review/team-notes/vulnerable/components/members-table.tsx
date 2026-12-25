import { changeRole, removeMember } from '@/app/workspaces/[workspaceId]/members/actions'
import type { Role } from '@/lib/types'

export type MemberRow = {
  user_id: string
  role: Role
  profiles: { display_name: string }
}

export function MembersTable({
  workspaceId,
  members,
  viewerRole,
}: {
  workspaceId: string
  members: MemberRow[]
  viewerRole: Role
}) {
  return (
    <table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Role</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {members.map((member) => (
          <tr key={member.user_id}>
            <td>{member.profiles.display_name}</td>
            <td>
              {viewerRole === 'owner' && member.role !== 'owner' ? (
                <form action={changeRole.bind(null, workspaceId, member.user_id)}>
                  <select name="role" defaultValue={member.role}>
                    <option value="member">Member</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button type="submit">Save</button>
                </form>
              ) : (
                member.role
              )}
            </td>
            <td>
              {viewerRole !== 'member' && member.role !== 'owner' && (
                <form action={removeMember.bind(null, workspaceId, member.user_id)}>
                  <button type="submit">Remove</button>
                </form>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
