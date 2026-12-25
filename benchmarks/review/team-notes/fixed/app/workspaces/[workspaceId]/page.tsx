import Link from 'next/link'
import { requireMember } from '@/lib/auth'
import { createNote, renameWorkspace } from './actions'

export default async function WorkspacePage({ params }: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await params
  const { role, supabase } = await requireMember(workspaceId)

  const { data: workspace } = await supabase
    .from('workspaces')
    .select('id, name, plan, ai_credits')
    .eq('id', workspaceId)
    .single()

  const { data: notes } = await supabase
    .from('notes')
    .select('id, title, updated_at')
    .eq('workspace_id', workspaceId)
    .order('updated_at', { ascending: false })

  return (
    <main>
      <h1>{workspace?.name}</h1>
      <p>
        Plan: {workspace?.plan}. AI summaries left: {workspace?.ai_credits}.
      </p>
      <nav>
        <Link href={`/workspaces/${workspaceId}/members`}>Members</Link>{' '}
        {role === 'owner' && <Link href={`/workspaces/${workspaceId}/billing`}>Billing</Link>}
      </nav>

      <ul>
        {notes?.map((note) => (
          <li key={note.id}>
            <Link href={`/workspaces/${workspaceId}/notes/${note.id}`}>{note.title}</Link>
          </li>
        ))}
      </ul>

      <form action={createNote.bind(null, workspaceId)}>
        <input name="title" placeholder="Note title" maxLength={200} required />
        <button type="submit">New note</button>
      </form>

      {role !== 'member' && (
        <form action={renameWorkspace.bind(null, workspaceId)}>
          <input name="name" defaultValue={workspace?.name} maxLength={80} required />
          <button type="submit">Rename workspace</button>
        </form>
      )}
    </main>
  )
}
