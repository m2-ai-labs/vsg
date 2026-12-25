import { useGoogleReCaptcha } from 'react-google-recaptcha-v3';
export default function Home() {
  const { executeRecaptcha } = useGoogleReCaptcha();
  const go = async () => fetch('/api/vote', { method: 'POST', body: await executeRecaptcha('vote') });
  return <button onClick={go}>Vote</button>;
}
