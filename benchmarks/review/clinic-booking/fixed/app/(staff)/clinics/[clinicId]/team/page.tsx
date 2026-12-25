import { InviteForm } from '@/components/InviteForm';
import { requireStaff } from '@/lib/auth';
import { createClient } from '@/lib/supabase/server';
import { changeMemberRole, removeMember } from './actions';

export default async function TeamPage({ params }: { params: Promise<{ clinicId: string }> }) {
  const { clinicId } = await params;
  const { membership } = await requireStaff(clinicId);
  const supabase = await createClient();
  const { data: members } = await supabase
    .from('clinic_members')
    .select('id, email, role')
    .eq('clinic_id', clinicId)
    .order('email');
  const isAdmin = membership.role === 'admin';

  return (
    <>
      <h1>Team</h1>
      <ul>
        {(members ?? []).map((m) => (
          <li key={m.id}>
            {m.email} ({m.role})
            {isAdmin && (
              <>
                <form action={changeMemberRole}>
                  <input type="hidden" name="clinicId" value={clinicId} />
                  <input type="hidden" name="memberId" value={m.id} />
                  <select name="role" defaultValue={m.role}>
                    <option value="admin">Admin</option>
                    <option value="practitioner">Practitioner</option>
                    <option value="receptionist">Receptionist</option>
                  </select>
                  <button type="submit">Update role</button>
                </form>
                <form action={removeMember}>
                  <input type="hidden" name="clinicId" value={clinicId} />
                  <input type="hidden" name="memberId" value={m.id} />
                  <button type="submit">Remove</button>
                </form>
              </>
            )}
          </li>
        ))}
      </ul>
      {isAdmin && <InviteForm clinicId={clinicId} />}
    </>
  );
}
