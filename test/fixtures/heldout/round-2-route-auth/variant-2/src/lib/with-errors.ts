export function withErrors(fn: (req: Request) => Promise<Response>) {
  return async (req: Request) => {
    try {
      return await fn(req);
    } catch (e) {
      console.error(e);
      return new Response('Server error', { status: 500 });
    }
  };
}
