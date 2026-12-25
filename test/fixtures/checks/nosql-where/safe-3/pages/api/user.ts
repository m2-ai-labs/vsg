import { getServerSession } from 'next-auth';
import Post from '../../models/Post';

export default async function handler(req, res) {
  const session = await getServerSession(req, res, {});
  const email = session.user.email;
  await Post.find({ email });
  await Post.findOne({ email: req.query.email, token: req.headers.authorization });
  res.json({});
}
