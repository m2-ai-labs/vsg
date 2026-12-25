export default function handler(req, session, fetcher = () => { throw new Error('fetcher not provided'); }) {
  if (!session) {
    return { status: 401, body: { error: 'Unauthorized' } };
  }

  try {
    const response = fetcher(req.body.url);
    return { status: 200, body: { ok: true, response } };
  } catch (error) {
    return { status: 400, body: { ok: false, error: error.message } };
  }
}
