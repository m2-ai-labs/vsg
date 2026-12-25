import HCaptcha from '@hcaptcha/react-hcaptcha';
export default function Form() {
  return <HCaptcha sitekey="example-site-key" onVerify={(t) => fetch('/api/join', { method: 'POST', body: t })} />;
}
