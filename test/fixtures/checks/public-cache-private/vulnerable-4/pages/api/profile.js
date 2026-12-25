import { lookup } from '../../lib/sessions';

export default async function handler(req, res) {
  const session = await lookup(req.cookies.session_id);
  if (!session) return res.status(401).json({ error: 'no' });
  res.setHeader('CDN-Cache-Control', 'max-age=600');
  res.status(200).json(session.profile);
}
