import { NextResponse } from 'next/server';
import { z } from 'zod';
import { requireUser } from '@/lib/auth';
import { HttpError, route } from '@/lib/http';
import { stripeClient } from '@/lib/stripe';
import { adminDb } from '@/lib/supabase/admin';
import type { AppointmentWithPatient } from '@/lib/types';

const input = z.object({
  appointmentId: z.uuid(),
  amountCents: z.number().int().min(50).optional(),
});

export const POST = route(async (request) => {
  const user = await requireUser();
  const { appointmentId, amountCents } = input.parse(await request.json());

  const { data: appointment } = await adminDb()
    .from('appointments')
    .select('*, patients(user_id, full_name, email)')
    .eq('id', appointmentId)
    .maybeSingle<AppointmentWithPatient>();

  if (!appointment || appointment.patients.user_id !== user.id) {
    throw new HttpError(404, 'Appointment not found');
  }
  if (appointment.status !== 'pending' || appointment.deposit_status === 'paid') {
    throw new HttpError(409, 'No deposit is due');
  }

  const amount = amountCents ?? appointment.deposit_cents;

  const session = await stripeClient().checkout.sessions.create({
    mode: 'payment',
    customer_email: appointment.patients.email,
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: 'usd',
          unit_amount: amount,
          product_data: { name: 'Appointment deposit' },
        },
      },
    ],
    metadata: { appointment_id: appointment.id },
    success_url: `${process.env.APP_URL}/my/appointments?paid=1`,
    cancel_url: `${process.env.APP_URL}/my/appointments`,
  });

  return NextResponse.json({ url: session.url });
});
