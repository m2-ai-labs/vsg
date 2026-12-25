export function withErrors(handler: (request: Request) => Promise<Response>) {
  return async (request: Request) => {
    try { return await handler(request); } catch { return new Response(null, { status: 500 }); }
  };
}
