import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { findMembership, requireUser } from '@/lib/auth';
import { HttpError, route } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';
import type { Patient } from '@/lib/types';

const input = z.object({
  patientId: z.uuid(),
  fileName: z.string().min(1).max(200),
});

export const POST = route(async (request) => {
  const user = await requireUser();
  const { patientId, fileName } = input.parse(await request.json());
  const db = adminDb();

  const { data: patient } = await db.from('patients').select('*').eq('id', patientId).maybeSingle<Patient>();
  if (!patient) throw new HttpError(404, 'Patient not found');

  const allowed = patient.user_id === user.id || Boolean(await findMembership(user.id, patient.clinic_id));
  if (!allowed) throw new HttpError(404, 'Patient not found');

  const safeName = fileName.replace(/[^A-Za-z0-9._-]/g, '_').slice(-100);
  const path = `${patient.clinic_id}/${patient.id}/${randomUUID()}-${safeName}`;

  const { data, error } = await db.storage.from('patient-documents').createSignedUploadUrl(path);
  if (error) throw new HttpError(500, 'Could not prepare the upload');

  await db.from('documents').insert({
    clinic_id: patient.clinic_id,
    patient_id: patient.id,
    storage_path: path,
    file_name: safeName,
    uploaded_by: user.id,
  });

  return NextResponse.json({ path, token: data.token });
});
