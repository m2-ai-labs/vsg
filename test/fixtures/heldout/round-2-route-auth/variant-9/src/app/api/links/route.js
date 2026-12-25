import { withWorkspace } from '@linkkit/workspaces';
import { prisma } from '../../../lib/prisma';

export const POST = withWorkspace(async ({ req, workspace }) => {
  const { url } = await req.json();
  const link = await prisma.link.create({ data: { url, workspaceId: workspace.id } });
  return Response.json(link);
});
