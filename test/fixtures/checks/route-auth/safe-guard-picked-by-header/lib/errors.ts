export class Refused extends Error { constructor(public status: number) { super('refused'); } }
export function toResponse(e: unknown) { if (e instanceof Refused) return Response.json({}, { status: e.status }); throw e; }
