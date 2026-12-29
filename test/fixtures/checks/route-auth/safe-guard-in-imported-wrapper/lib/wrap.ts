import { step2 } from './step2';
export function withOrg(handler: (req: Request, ctx: any) => Promise<Response>) {
  return async (req: Request, ctx: any) => { await step2(ctx.params.id); return handler(req, ctx); };
}
