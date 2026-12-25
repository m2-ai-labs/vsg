import 'server-only';
import { HttpError } from '@/lib/http';
import { adminDb } from '@/lib/supabase/admin';
import { createClient } from '@/lib/supabase/server';
import type { StaffRole } from '@/lib/types';

export async function requireUser() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) throw new HttpError(401, 'Please sign in');
  return user;
}

export async function findMembership(userId: string, clinicId: string) {
  const { data } = await adminDb()
    .from('clinic_members')
    .select('id, clinic_id, role')
    .eq('user_id', userId)
    .eq('clinic_id', clinicId)
    .maybeSingle<{ id: string; clinic_id: string; role: StaffRole }>();
  return data;
}

export async function requireStaff(clinicId: string, roles?: StaffRole[]) {
  const user = await requireUser();
  const membership = await findMembership(user.id, clinicId);

  if (!membership) throw new HttpError(403, 'Not a member of this clinic');
  if (roles && !roles.includes(membership.role)) throw new HttpError(403, 'Your role cannot do this');

  return { user, membership };
}
