import { PrismaClient } from '@prisma/client';
import { formatRichText } from '../../lib/format';

const prisma = new PrismaClient();

export default async function Review() {
  const review = await prisma.review.findFirst();
  return <div dangerouslySetInnerHTML={{ __html: formatRichText(review.comment) }} />;
}
