'use client';

import { useActionState } from 'react';
import { inviteMember } from '@/app/(staff)/clinics/[clinicId]/team/actions';

export function InviteForm({ clinicId }: { clinicId: string }) {
  const [link, action] = useActionState(inviteMember, '');

  return (
    <form action={action}>
      <input type="hidden" name="clinicId" value={clinicId} />
      <input name="email" type="email" placeholder="Colleague email" required />
      <select name="role" defaultValue="receptionist">
        <option value="admin">Admin</option>
        <option value="practitioner">Practitioner</option>
        <option value="receptionist">Receptionist</option>
      </select>
      <button type="submit">Create invite link</button>
      <output>{link}</output>
    </form>
  );
}
