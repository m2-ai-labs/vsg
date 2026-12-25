import Link from 'next/link';
import { requireStaff } from '@/lib/auth';
import { createClient } from '@/lib/supabase/server';
import { createPatient } from './actions';

export default async function PatientsPage({ params }: { params: Promise<{ clinicId: string }> }) {
  const { clinicId } = await params;
  await requireStaff(clinicId);
  const supabase = await createClient();

  const { data: patients } = await supabase
    .from('patients')
    .select('id, full_name, email')
    .eq('clinic_id', clinicId)
    .order('full_name');

  return (
    <>
      <h1>Patients</h1>
      <ul>
        {(patients ?? []).map((p) => (
          <li key={p.id}>
            <Link href={`/clinics/${clinicId}/patients/${p.id}`}>{p.full_name}</Link> {p.email}
          </li>
        ))}
      </ul>
      <form action={createPatient}>
        <input type="hidden" name="clinicId" value={clinicId} />
        <input name="fullName" placeholder="Full name" required />
        <input name="email" type="email" placeholder="Email" required />
        <input name="phone" placeholder="Phone" />
        <button type="submit">Add patient</button>
      </form>
    </>
  );
}
