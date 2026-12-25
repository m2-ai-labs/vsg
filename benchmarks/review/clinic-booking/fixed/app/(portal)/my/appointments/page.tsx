import { cancelAppointment } from '@/app/book/actions';
import { DepositButton } from '@/components/DepositButton';
import { DocumentUpload } from '@/components/DocumentUpload';
import { requireUser } from '@/lib/auth';
import { money, when } from '@/lib/format';
import { createClient } from '@/lib/supabase/server';

export default async function MyAppointmentsPage() {
  const user = await requireUser();
  const supabase = await createClient();

  const { data: appointments } = await supabase
    .from('appointments')
    .select('*, patients!inner(user_id)')
    .eq('patients.user_id', user.id)
    .order('starts_at');

  return (
    <>
      <h1>My appointments</h1>
      {(appointments ?? []).map((a) => (
        <section key={a.id}>
          <h2>{when(a.starts_at)}</h2>
          <p>
            {a.status}, deposit {money(a.deposit_cents)} {a.deposit_status}
          </p>
          {a.status === 'pending' && a.deposit_status === 'unpaid' && (
            <DepositButton appointmentId={a.id} depositCents={a.deposit_cents} />
          )}
          <DocumentUpload patientId={a.patient_id} />
          <form action={cancelAppointment}>
            <input type="hidden" name="appointmentId" value={a.id} />
            <button type="submit">Cancel</button>
          </form>
        </section>
      ))}
    </>
  );
}
