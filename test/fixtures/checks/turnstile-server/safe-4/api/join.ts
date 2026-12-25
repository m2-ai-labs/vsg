import axios from 'axios';

export default async function handler(req, res) {
  const { data } = await axios.post('https://api.hcaptcha.com/siteverify', new URLSearchParams({ response: req.body }));
  if (data.success !== true) {
    throw new Error('captcha failed');
  }
  res.status(200).end();
}
