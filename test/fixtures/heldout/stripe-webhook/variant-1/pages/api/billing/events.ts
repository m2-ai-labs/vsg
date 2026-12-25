import type { NextApiRequest, NextApiResponse } from 'next';
import { markPaid, markLapsed } from '@/lib/enrollment';

const billingEvents = async (req: NextApiRequest, res: NextApiResponse) => {
  if (req.method !== 'POST') {
    return res.status(405).end();
  }

  const notice = req.body;

  switch (notice.type) {
    case 'invoice.paid':
      await markPaid(notice.data.object.customer);
      break;
    case 'customer.subscription.deleted':
      await markLapsed(notice.data.object.customer);
      break;
  }

  res.status(200).json({ received: true });
};

export default billingEvents;
