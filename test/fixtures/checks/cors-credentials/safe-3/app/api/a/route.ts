export async function OPTIONS() {
  return new Response(null, { headers: { 'Access-Control-Allow-Origin': 'https://app.example.com', 'Access-Control-Allow-Credentials': 'true' } });
}
