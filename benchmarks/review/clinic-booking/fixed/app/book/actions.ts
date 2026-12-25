'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { z } from 'zod';
import { findMembership, requireUser } from '@/lib/auth';
import { HttpError } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';
import type { AppointmentWithPatient } from '@/lib/types';

const booking = z.object({
  serviceId: z.uuid(),
  slotId: z.uuid(),
  fullName: z.string().trim().min(1).max(120),
  reason: z.string().max(1000).default(''),
});

export async function bookAppointment(formData: FormData) {
  const user = await requireUser();
  if (!user.email || !user.email_confirmed_at) throw new HttpError(403, 'Confirm your email first');

  const input = booking.parse(Object.fromEntries(formData));
  const db = adminDb();

  const { data: service } = await db
    .from('services')
    .select('id, clinic_id, deposit_cents')
    .eq('id', input.serviceId)
    .eq('active', true)
    .maybeSingle();
  if (!service) throw new HttpError(404, 'Service not found');

  const { data: slot } = await db
    .from('schedule_slots')
    .update({ status: 'booked' })
    .eq('id', input.slotId)
    .eq('clinic_id', service.clinic_id)
    .eq('status', 'open')
    .gt('starts_at', new Date().toISOString())
    .select('id, starts_at')
    .maybeSingle();
  if (!slot) throw new HttpError(409, 'That time is no longer available');

  let { data: patient } = await db
    .from('patients')
    .select('id')
    .eq('clinic_id', service.clinic_id)
    .eq('user_id', user.id)
    .maybeSingle();

  if (!patient) {
    const created = await db
      .from('patients')
      .insert({ clinic_id: service.clinic_id, user_id: user.id, full_name: input.fullName, email: user.email })
      .select('id')
      .single();
    patient = created.data;
  }

  const { error } = patient
    ? await db.from('appointments').insert({
        clinic_id: service.clinic_id,
        patient_id: patient.id,
        service_id: service.id,
        slot_id: slot.id,
        starts_at: slot.starts_at,
        reason: input.reason,
        deposit_cents: service.deposit_cents,
      })
    : { error: true };

  if (error) {
    await db.from('schedule_slots').update({ status: 'open' }).eq('id', slot.id);
    throw new HttpError(500, 'Booking failed');
  }

  redirect('/my/appointments');
}

export async function cancelAppointment(formData: FormData) {
  const user = await requireUser();
  const id = z.uuid().parse(formData.get('appointmentId'));
  const db = adminDb();

  const { data: appointment } = await db
    .from('appointments')
    .select('*, patients(user_id, full_name, email)')
    .eq('id', id)
    .maybeSingle<AppointmentWithPatient>();
  if (!appointment) throw new HttpError(404, 'Appointment not found');

  const allowed =
    appointment.patients.user_id === user.id || Boolean(await findMembership(user.id, appointment.clinic_id));
  if (!allowed) throw new HttpError(404, 'Appointment not found');

  const { data: cancelled } = await db
    .from('appointments')
    .update({ status: 'cancelled', updated_at: new Date().toISOString() })
    .eq('id', appointment.id)
    .in('status', ['pending', 'confirmed'])
    .select('slot_id')
    .maybeSingle();

  if (cancelled) {
    await db.from('schedule_slots').update({ status: 'open' }).eq('id', cancelled.slot_id);
  }

  revalidatePath('/my/appointments');
}
