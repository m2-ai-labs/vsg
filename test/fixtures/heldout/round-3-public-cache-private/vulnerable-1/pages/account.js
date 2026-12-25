import { loadAccount } from '../lib/loadAccount';

export default function Account({ account }) {
  return <h1>{account.email}</h1>;
}

export async function getServerSideProps({ req, res }) {
  const token = req.cookies['sb-access-token'];
  res.setHeader('Cache-Control', 'public, s-maxage=30, stale-while-revalidate=120');
  const account = await loadAccount(token);
  return { props: { account } };
}
