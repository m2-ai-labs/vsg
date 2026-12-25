import { NextResponse } from 'next/server';
import { z } from 'zod';
import { findMembership, requireUser } from '@/lib/auth';
import { HttpError, route } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';
import type { AppointmentWithPatient } from '@/lib/types';

type Context = { params: Promise<{ id: string }> };

const patientChanges = z.object({
  reason: z.string().max(1000).optional(),
});

const staffChanges = patientChanges.extend({
  status: z.enum(['confirmed', 'completed', 'no_show']).optional(),
});

async function loadForActor(id: string, userId: string) {
  const { data: appointment } = await adminDb()
    .from('appointments')
    .select('*, patients(user_id, full_name, email)')
    .eq('id', id)
    .maybeSingle<AppointmentWithPatient>();

  if (!appointment) throw new HttpError(404, 'Appointment not found');

  const isStaff = Boolean(await findMembership(userId, appointment.clinic_id));
  const isOwner = appointment.patients.user_id === userId;
  if (!isStaff && !isOwner) throw new HttpError(404, 'Appointment not found');

  return { appointment, isStaff };
}

export const GET = route<Context>(async (_request, { params }) => {
  const user = await requireUser();
  const { id } = await params;
  const { appointment } = await loadForActor(id, user.id);

  return NextResponse.json({
    id: appointment.id,
    startsAt: appointment.starts_at,
    status: appointment.status,
    reason: appointment.reason,
    depositCents: appointment.deposit_cents,
    depositStatus: appointment.deposit_status,
  });
});

export const PATCH = route<Context>(async (request, { params }) => {
  const user = await requireUser();
  const { id } = await params;
  const { appointment, isStaff } = await loadForActor(id, user.id);

  const schema = isStaff ? staffChanges : patientChanges;
  const changes = schema.parse(await request.json());

  const { error } = await adminDb()
    .from('appointments')
    .update({ ...changes, updated_at: new Date().toISOString() })
    .eq('id', appointment.id)
    .neq('status', 'cancelled');

  if (error) throw new HttpError(400, 'Could not update the appointment');
  return NextResponse.json({ ok: true });
});
