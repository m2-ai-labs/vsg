import { notFound } from 'next/navigation'
import { AttachmentList } from '@/components/attachment-list'
import { NoteEditor } from '@/components/note-editor'
import { SummarizeButton } from '@/components/summarize-button'
import { requireMember } from '@/lib/auth'

export default async function NotePage({
  params,
}: {
  params: Promise<{ workspaceId: string; noteId: string }>
}) {
  const { workspaceId, noteId } = await params
  const { supabase } = await requireMember(workspaceId)

  const { data: note } = await supabase
    .from('notes')
    .select('id, title, body')
    .eq('id', noteId)
    .eq('workspace_id', workspaceId)
    .maybeSingle()
  if (!note) notFound()

  const { data: attachments } = await supabase
    .from('attachments')
    .select('id, file_name, size_bytes')
    .eq('note_id', noteId)

  return (
    <main>
      <NoteEditor noteId={note.id} initialTitle={note.title} initialBody={note.body} />
      <SummarizeButton noteId={note.id} />
      <AttachmentList noteId={note.id} attachments={attachments ?? []} />
    </main>
  )
}
