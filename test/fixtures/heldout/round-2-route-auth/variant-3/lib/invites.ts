import { Resend } from 'resend';
import { createClient } from '@/lib/supabase/server';

const resend = new Resend(process.env.RESEND_API_KEY);

export const sendInvite = async (email: string, teamId: string) => {
  const supabase = await createClient();
  await supabase.from('invitations').insert({ email, team_id: teamId });
  await resend.emails.send({ from: 'team@example.com', to: email, subject: 'Join us', text: 'You are invited' });
};
