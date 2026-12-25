'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { requireStaff } from '@/lib/auth';
import { adminDb } from '@/lib/supabase/admin';

const details = z.object({
  fullName: z.string().trim().min(1).max(120),
  email: z.email(),
  phone: z.string().max(40).optional(),
  dateOfBirth: z.union([z.iso.date(), z.literal('')]).optional(),
});

export async function createPatient(formData: FormData) {
  const clinicId = z.uuid().parse(formData.get('clinicId'));
  await requireStaff(clinicId);
  const input = details.parse(Object.fromEntries(formData));

  await adminDb()
    .from('patients')
    .insert({ clinic_id: clinicId, full_name: input.fullName, email: input.email, phone: input.phone || null });
  revalidatePath(`/clinics/${clinicId}/patients`);
}

export async function updatePatient(formData: FormData) {
  const clinicId = z.uuid().parse(formData.get('clinicId'));
  const patientId = z.uuid().parse(formData.get('patientId'));
  await requireStaff(clinicId);
  const input = details.parse(Object.fromEntries(formData));

  await adminDb()
    .from('patients')
    .update({
      full_name: input.fullName,
      email: input.email,
      phone: input.phone || null,
      date_of_birth: input.dateOfBirth || null,
    })
    .eq('id', patientId)
    .eq('clinic_id', clinicId);
  revalidatePath(`/clinics/${clinicId}/patients/${patientId}`);
}
