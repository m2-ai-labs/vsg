import { Mistral } from '@mistralai/mistralai';

export function Translator({ credential, text }: { credential: string; text: string }) {
  async function go() {
    const client = new Mistral({ apiKey: credential });
    await client.chat.complete({ model: 'mistral-small-latest', messages: [{ role: 'user', content: text }] });
  }
  return <button onClick={go}>Translate</button>;
}
