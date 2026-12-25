import { acceptInvite } from '@/app/invite/actions';

export default async function InvitePage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;

  return (
    <form action={acceptInvite}>
      <input type="hidden" name="token" value={token} />
      <p>You have been invited to join a clinic team.</p>
      <button type="submit">Accept invite</button>
    </form>
  );
}
