import { corsHeaders } from '../_shared/cors.ts';
Deno.serve((req) => new Response('ok', { headers: corsHeaders(req.headers.get('origin')) }));
