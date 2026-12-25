'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { requireStaff } from '@/lib/auth';
import { HttpError } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';

const slotInput = z.object({
  clinicId: z.uuid(),
  practitionerId: z.uuid(),
  startsAt: z.coerce.date(),
});

export async function createSlot(formData: FormData) {
  const input = slotInput.parse(Object.fromEntries(formData));
  await requireStaff(input.clinicId);
  const db = adminDb();

  const { data: practitioner } = await db
    .from('clinic_members')
    .select('id')
    .eq('id', input.practitionerId)
    .eq('clinic_id', input.clinicId)
    .maybeSingle();
  if (!practitioner) throw new HttpError(404, 'Practitioner not found');

  await db.from('schedule_slots').insert({
    clinic_id: input.clinicId,
    practitioner_id: practitioner.id,
    starts_at: input.startsAt.toISOString(),
  });
  revalidatePath(`/clinics/${input.clinicId}`);
}

export async function removeSlot(formData: FormData) {
  const clinicId = z.uuid().parse(formData.get('clinicId'));
  const slotId = z.uuid().parse(formData.get('slotId'));
  await requireStaff(clinicId);

  await adminDb().from('schedule_slots').delete().eq('id', slotId).eq('clinic_id', clinicId).eq('status', 'open');
  revalidatePath(`/clinics/${clinicId}`);
}
