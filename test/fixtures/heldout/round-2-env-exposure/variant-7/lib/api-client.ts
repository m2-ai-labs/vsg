const base = process.env.NEXT_PUBLIC_API_URL ?? '/api';

export async function apiFetch(path: string) {
  const { NEXT_PUBLIC_API_TOKEN } = process.env;
  return fetch(`${base}${path}`, { headers: { Authorization: `Bearer ${NEXT_PUBLIC_API_TOKEN}` } });
}
