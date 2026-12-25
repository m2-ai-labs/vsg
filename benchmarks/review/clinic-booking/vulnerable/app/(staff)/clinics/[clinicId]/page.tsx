import Link from 'next/link';
import { cancelAppointment } from '@/app/book/actions';
import { ReminderButton } from '@/components/ReminderButton';
import { requireStaff } from '@/lib/auth';
import { when } from '@/lib/format';
import { createClient } from '@/lib/supabase/server';
import { createSlot, removeSlot } from './schedule/actions';

export default async function ClinicSchedulePage({ params }: { params: Promise<{ clinicId: string }> }) {
  const { clinicId } = await params;
  await requireStaff(clinicId);
  const supabase = await createClient();

  const { data: appointments } = await supabase
    .from('appointments')
    .select('id, starts_at, status, deposit_status, reason, patients(full_name)')
    .eq('clinic_id', clinicId)
    .neq('status', 'cancelled')
    .order('starts_at');
  const { data: practitioners } = await supabase
    .from('clinic_members')
    .select('id, email')
    .eq('clinic_id', clinicId)
    .in('role', ['admin', 'practitioner']);
  const { data: openSlots } = await supabase
    .from('schedule_slots')
    .select('id, starts_at')
    .eq('clinic_id', clinicId)
    .eq('status', 'open')
    .order('starts_at');

  return (
    <>
      <nav>
        <Link href={`/clinics/${clinicId}/patients`}>Patients</Link>
        <Link href={`/clinics/${clinicId}/services`}>Services</Link>
        <Link href={`/clinics/${clinicId}/team`}>Team</Link>
      </nav>
      <h1>Schedule</h1>
      {(appointments ?? []).map((a) => (
        <article key={a.id}>
          <h2>{when(a.starts_at)}</h2>
          <p>
            {a.status}, deposit {a.deposit_status}
          </p>
          <p>{a.reason}</p>
          <ReminderButton appointmentId={a.id} />
          <form action={cancelAppointment}>
            <input type="hidden" name="appointmentId" value={a.id} />
            <button type="submit">Cancel</button>
          </form>
        </article>
      ))}
      <h2>Open times</h2>
      <ul>
        {(openSlots ?? []).map((slot) => (
          <li key={slot.id}>
            {when(slot.starts_at)}
            <form action={removeSlot}>
              <input type="hidden" name="clinicId" value={clinicId} />
              <input type="hidden" name="slotId" value={slot.id} />
              <button type="submit">Remove</button>
            </form>
          </li>
        ))}
      </ul>
      <form action={createSlot}>
        <input type="hidden" name="clinicId" value={clinicId} />
        <select name="practitionerId">
          {(practitioners ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.email}
            </option>
          ))}
        </select>
        <input type="datetime-local" name="startsAt" required />
        <button type="submit">Add time</button>
      </form>
    </>
  );
}
