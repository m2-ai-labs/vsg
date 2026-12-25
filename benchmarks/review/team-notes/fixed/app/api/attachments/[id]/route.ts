import { NextResponse } from 'next/server'
import { getUser } from '@/lib/auth'
import { createClient } from '@/lib/supabase/server'

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { id } = await params
  const supabase = await createClient()
  const { data: attachment } = await supabase
    .from('attachments')
    .select('path, file_name')
    .eq('id', id)
    .maybeSingle()
  if (!attachment) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  const { data: signed } = await supabase.storage
    .from('attachments')
    .createSignedUrl(attachment.path, 60, { download: attachment.file_name })
  if (!signed) return NextResponse.json({ error: 'Not found' }, { status: 404 })

  return NextResponse.redirect(signed.signedUrl)
}
