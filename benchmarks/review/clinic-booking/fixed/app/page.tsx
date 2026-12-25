import Link from 'next/link';
import { adminDb } from '@/lib/supabase/admin';
import { createClient } from '@/lib/supabase/server';

export default async function HomePage() {
  const supabase = await createClient();
  const { data: clinics } = await supabase.from('clinics').select('id, name, slug').order('name');
  const {
    data: { user },
  } = await supabase.auth.getUser();

  const { data: memberships } = user
    ? await adminDb().from('clinic_members').select('clinic_id').eq('user_id', user.id)
    : { data: [] };
  const staffOf = new Set((memberships ?? []).map((m) => m.clinic_id));

  return (
    <>
      <h1>Book a visit</h1>
      <ul>
        {(clinics ?? []).map((clinic) => (
          <li key={clinic.id}>
            <Link href={`/book/${clinic.slug}`}>{clinic.name}</Link>
            {staffOf.has(clinic.id) && <Link href={`/clinics/${clinic.id}`}> Staff area</Link>}
          </li>
        ))}
      </ul>
    </>
  );
}
