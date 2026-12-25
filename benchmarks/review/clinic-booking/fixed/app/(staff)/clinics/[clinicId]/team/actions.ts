'use server';

import { createHash, randomBytes } from 'node:crypto';
import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { requireStaff } from '@/lib/auth';
import { adminDb } from '@/lib/supabase/admin';

const role = z.enum(['admin', 'practitioner', 'receptionist']);

const invite = z.object({
  clinicId: z.uuid(),
  email: z.email().toLowerCase(),
  role,
});

export async function inviteMember(_previous: string, formData: FormData) {
  const input = invite.parse(Object.fromEntries(formData));
  await requireStaff(input.clinicId, ['admin']);

  const token = randomBytes(32).toString('hex');
  const { error } = await adminDb()
    .from('clinic_invites')
    .insert({
      clinic_id: input.clinicId,
      email: input.email,
      role: input.role,
      token_hash: createHash('sha256').update(token).digest('hex'),
      expires_at: new Date(Date.now() + 3 * 24 * 60 * 60 * 1000).toISOString(),
    });

  return error ? 'Could not create the invite' : `${process.env.APP_URL}/invite/${token}`;
}

export async function changeMemberRole(formData: FormData) {
  const clinicId = z.uuid().parse(formData.get('clinicId'));
  const memberId = z.uuid().parse(formData.get('memberId'));
  const nextRole = role.parse(formData.get('role'));
  await requireStaff(clinicId, ['admin']);

  await adminDb().from('clinic_members').update({ role: nextRole }).eq('id', memberId).eq('clinic_id', clinicId);
  revalidatePath(`/clinics/${clinicId}/team`);
}

export async function removeMember(formData: FormData) {
  const clinicId = z.uuid().parse(formData.get('clinicId'));
  const memberId = z.uuid().parse(formData.get('memberId'));
  await requireStaff(clinicId, ['admin']);
  const db = adminDb();

  const { data: removed } = await db
    .from('clinic_members')
    .delete()
    .eq('id', memberId)
    .eq('clinic_id', clinicId)
    .select('email')
    .maybeSingle();

  if (removed) {
    await db.from('clinic_invites').delete().eq('clinic_id', clinicId).eq('email', removed.email.toLowerCase());
  }
  revalidatePath(`/clinics/${clinicId}/team`);
}
