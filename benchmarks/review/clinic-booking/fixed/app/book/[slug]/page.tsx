import { notFound } from 'next/navigation';
import { bookAppointment } from '@/app/book/actions';
import { money, when } from '@/lib/format';
import { createClient } from '@/lib/supabase/server';

export default async function BookPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const supabase = await createClient();

  const { data: clinic } = await supabase.from('clinics').select('*').eq('slug', slug).maybeSingle();
  if (!clinic) notFound();

  const { data: services } = await supabase
    .from('services')
    .select('id, name, deposit_cents')
    .eq('clinic_id', clinic.id)
    .eq('active', true);
  const { data: slots } = await supabase
    .from('schedule_slots')
    .select('id, starts_at')
    .eq('clinic_id', clinic.id)
    .eq('status', 'open')
    .gt('starts_at', new Date().toISOString())
    .order('starts_at');

  return (
    <form action={bookAppointment}>
      <h1>{clinic.name}</h1>
      <select name="serviceId" required>
        {(services ?? []).map((s) => (
          <option key={s.id} value={s.id}>
            {s.name} ({money(s.deposit_cents)} deposit)
          </option>
        ))}
      </select>
      <select name="slotId" required>
        {(slots ?? []).map((slot) => (
          <option key={slot.id} value={slot.id}>
            {when(slot.starts_at, clinic.timezone)}
          </option>
        ))}
      </select>
      <input name="fullName" placeholder="Your full name" required />
      <textarea name="reason" placeholder="Reason for your visit" maxLength={1000} />
      <button type="submit">Book</button>
    </form>
  );
}
