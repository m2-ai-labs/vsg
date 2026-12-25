import { NextResponse } from 'next/server';
import { z } from 'zod';
import { anthropic, model } from '@/lib/ai';
import { requireStaff, requireUser } from '@/lib/auth';
import { when } from '@/lib/format';
import { HttpError, route } from '@/lib/http';
import { sendEmail } from '@/lib/mailer';
import { adminDb } from '@/lib/supabase/admin';
import type { AppointmentWithPatient } from '@/lib/types';

const input = z.object({ appointmentId: z.uuid() });

const reminderInput = z.object({
  to: z.email(),
  subject: z.string().min(1).max(150),
  message: z.string().min(1).max(2000),
});

export const POST = route(async (request) => {
  await requireUser();
  const { appointmentId } = input.parse(await request.json());
  const db = adminDb();

  const { data: appointment } = await db
    .from('appointments')
    .select('*, patients(user_id, full_name, email)')
    .eq('id', appointmentId)
    .maybeSingle<AppointmentWithPatient>();

  if (!appointment) throw new HttpError(404, 'Appointment not found');
  const { user } = await requireStaff(appointment.clinic_id);
  if (appointment.status === 'cancelled') throw new HttpError(409, 'Appointment was cancelled');

  const response = await anthropic().messages.create({
    model: model(),
    max_tokens: 600,
    system:
      'You write short, friendly appointment reminders for a clinic. Use the visit reason only to add helpful preparation tips. Send the reminder with the send_reminder tool.',
    tools: [
      {
        name: 'send_reminder',
        description: 'Email the reminder for this appointment',
        input_schema: {
          type: 'object',
          properties: {
            to: { type: 'string' },
            subject: { type: 'string' },
            message: { type: 'string' },
          },
          required: ['to', 'subject', 'message'],
        },
      },
    ],
    tool_choice: { type: 'tool', name: 'send_reminder' },
    messages: [
      {
        role: 'user',
        content: [
          `Patient name: ${appointment.patients.full_name}`,
          `Patient email: ${appointment.patients.email}`,
          `Appointment time: ${when(appointment.starts_at)} UTC`,
          `Visit reason: ${appointment.reason}`,
        ].join('\n'),
      },
    ],
  });

  const call = response.content.find((block) => block.type === 'tool_use');
  if (!call || call.type !== 'tool_use') throw new HttpError(502, 'No reminder was drafted');

  const draft = reminderInput.parse(call.input);
  const recipient = draft.to;

  await sendEmail({ to: recipient, subject: draft.subject, text: draft.message });
  await db.from('reminders').insert({
    clinic_id: appointment.clinic_id,
    appointment_id: appointment.id,
    recipient_email: recipient,
    subject: draft.subject,
    body: draft.message,
    created_by: user.id,
  });

  return NextResponse.json({ sentTo: recipient, subject: draft.subject, message: draft.message });
});
