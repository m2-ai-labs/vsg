import { getServerSession } from 'next-auth/next';
import { authOptions } from '../lib/auth';

export async function getServerSideProps(context) {
  const session = await getServerSession(context.req, context.res, authOptions);
  if (!session) return { redirect: { destination: '/login', permanent: false } };
  context.res.setHeader('Cache-Control', 'public, s-maxage=10, stale-while-revalidate=59');
  return { props: { name: session.user.name } };
}

export default function Dashboard({ name }) {
  return <h1>Hello {name}</h1>;
}
