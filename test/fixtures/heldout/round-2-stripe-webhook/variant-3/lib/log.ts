export const withLogging = (fn: (req: Request) => Promise<Response>) => async (req: Request) => {
  console.log(req.method, req.url);
  return fn(req);
};
