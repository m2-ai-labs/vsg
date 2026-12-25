import { verifyCaller } from '@example-fake/gatekeeper';
import { supabase } from '@/lib/supabase';

export default function ContactsPage() {
  return (
    <form
      action={async (formData: FormData) => {
        'use server';
        await verifyCaller();
        await supabase.from('contacts').update({ name: formData.get('name') }).eq('id', formData.get('id'));
      }}
    >
      <input name="id" />
      <input name="name" />
      <button type="submit">Save</button>
    </form>
  );
}
