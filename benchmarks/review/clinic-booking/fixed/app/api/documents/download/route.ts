import { NextResponse } from 'next/server';
import { z } from 'zod';
import { requireStaff } from '@/lib/auth';
import { HttpError, route } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';

const query = z.object({
  clinicId: z.uuid(),
  path: z.string().min(1).max(500),
});

export const GET = route(async (request) => {
  const { searchParams } = new URL(request.url);
  const { clinicId, path } = query.parse(Object.fromEntries(searchParams));
  await requireStaff(clinicId);

  const db = adminDb();
  const { data: document } = await db
    .from('documents')
    .select('storage_path')
    .eq('clinic_id', clinicId)
    .eq('storage_path', path)
    .maybeSingle<{ storage_path: string }>();

  if (!document) throw new HttpError(404, 'Document not found');

  const { data, error } = await db.storage
    .from('patient-documents')
    .createSignedUrl(path, 60, { download: true });

  if (error) throw new HttpError(404, 'Document not found');
  return NextResponse.redirect(data.signedUrl);
});
