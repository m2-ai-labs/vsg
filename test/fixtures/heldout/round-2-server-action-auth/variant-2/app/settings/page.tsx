import { redirect } from 'next/navigation';
import { createClient } from '@/lib/supabase/server';

export default function SettingsPage() {
  async function deleteWorkspace(formData: FormData) {
    'use server';
    const supabase = await createClient();
    await supabase.auth.getUser();
    await supabase.from('workspaces').delete().eq('id', formData.get('id'));
  }

  async function renameWorkspace(formData: FormData) {
    'use server';
    const supabase = await createClient();
    await supabase.from('workspaces').update({ name: formData.get('name') }).eq('id', formData.get('id'));
    const { data: { user } } = await supabase.auth.getUser();
    if (!user) redirect('/login');
  }

  return (
    <>
      <form action={deleteWorkspace}><input name="id" /><button>Delete</button></form>
      <form action={renameWorkspace}><input name="id" /><input name="name" /><button>Rename</button></form>
    </>
  );
}
