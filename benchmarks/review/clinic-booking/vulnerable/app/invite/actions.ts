'use server';

import { createHash } from 'node:crypto';
import { redirect } from 'next/navigation';
import { z } from 'zod';
import { requireUser } from '@/lib/auth';
import { HttpError } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';

export async function acceptInvite(formData: FormData) {
  const user = await requireUser();
  if (!user.email || !user.email_confirmed_at) throw new HttpError(403, 'Confirm your email first');

  const token = z.string().length(64).parse(formData.get('token'));
  const db = adminDb();

  const { data: invite } = await db
    .from('clinic_invites')
    .update({ accepted_at: new Date().toISOString() })
    .eq('token_hash', createHash('sha256').update(token).digest('hex'))
    .eq('email', user.email.toLowerCase())
    .is('accepted_at', null)
    .gt('expires_at', new Date().toISOString())
    .select('clinic_id, role')
    .maybeSingle();

  if (!invite) throw new HttpError(404, 'This invite is not valid');

  await db
    .from('clinic_members')
    .upsert(
      { clinic_id: invite.clinic_id, user_id: user.id, email: user.email.toLowerCase(), role: invite.role },
      { onConflict: 'clinic_id,user_id', ignoreDuplicates: true },
    );

  redirect(`/clinics/${invite.clinic_id}`);
}
