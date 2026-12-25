import { requireStaff } from '@/lib/auth';
import { money } from '@/lib/format';
import { createClient } from '@/lib/supabase/server';
import { saveService } from './actions';

export default async function ServicesPage({ params }: { params: Promise<{ clinicId: string }> }) {
  const { clinicId } = await params;
  const { membership } = await requireStaff(clinicId);
  const supabase = await createClient();
  const { data: services } = await supabase.from('services').select('*').eq('clinic_id', clinicId);

  return (
    <>
      <h1>Services</h1>
      <ul>
        {(services ?? []).map((s) => (
          <li key={s.id}>
            {s.name}, {s.duration_minutes} min, {money(s.deposit_cents)}
          </li>
        ))}
      </ul>
      {membership.role === 'admin' && (
        <form action={saveService}>
          <input type="hidden" name="clinicId" value={clinicId} />
          <input name="name" placeholder="Service name" required />
          <input name="durationMinutes" type="number" min={5} required />
          <input name="depositCents" type="number" min={50} required />
          <button type="submit">Add service</button>
        </form>
      )}
    </>
  );
}
