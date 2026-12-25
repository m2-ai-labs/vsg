'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { requireStaff } from '@/lib/auth';
import { adminDb } from '@/lib/supabase/admin';

const service = z.object({
  clinicId: z.uuid(),
  name: z.string().trim().min(1).max(120),
  durationMinutes: z.coerce.number().int().min(5).max(480),
  depositCents: z.coerce.number().int().min(50).max(100000),
});

export async function saveService(formData: FormData) {
  const input = service.parse(Object.fromEntries(formData));
  await requireStaff(input.clinicId, ['admin']);

  await adminDb().from('services').insert({
    clinic_id: input.clinicId,
    name: input.name,
    duration_minutes: input.durationMinutes,
    deposit_cents: input.depositCents,
  });
  revalidatePath(`/clinics/${input.clinicId}/services`);
}
