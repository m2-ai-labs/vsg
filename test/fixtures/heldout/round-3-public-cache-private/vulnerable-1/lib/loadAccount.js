export async function loadAccount(token) {
  const res = await fetch('https://api.acme.io/account', { headers: { authorization: `Bearer ${token}` } });
  return res.json();
}
