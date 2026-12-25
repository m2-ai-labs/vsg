export function corsHeaders(origin: string | null) {
  const allowed = origin && origin.endsWith('example.com') ? origin : 'https://example.com';
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Credentials': 'true',
  };
}
