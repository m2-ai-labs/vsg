import { currentUser } from '@clerk/nextjs/server';
export default async function Page() {
  const user = await currentUser();
  return <p>{user?.firstName}</p>;
}
