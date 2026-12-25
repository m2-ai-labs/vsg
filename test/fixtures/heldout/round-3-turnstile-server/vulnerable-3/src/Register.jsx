import HCaptcha from '@hcaptcha/react-hcaptcha';

export default function Register() {
  async function onVerify(token) {
    const res = await fetch('https://api.hcaptcha.com/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: import.meta.env.VITE_HCAPTCHA_SECRET, response: token }),
    });
    const data = await res.json();
    if (!data.success) throw new Error('bot');
  }
  return <HCaptcha sitekey={import.meta.env.VITE_HCAPTCHA_SITEKEY} onVerify={onVerify} />;
}
