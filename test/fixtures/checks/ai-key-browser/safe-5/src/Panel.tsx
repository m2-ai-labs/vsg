import OpenAI from 'openai';
export function Panel({ label }: { label: string }) {
  const go = () => {
    const input = document.getElementById('key') as HTMLInputElement;
    new OpenAI({ apiKey: input.value, dangerouslyAllowBrowser: true });
    new OpenAI({ apiKey: (document.querySelector('#key') as HTMLInputElement).value, dangerouslyAllowBrowser: true });
    new OpenAI({ apiKey: sessionStorage.getItem('k')!, dangerouslyAllowBrowser: true });
  };
  return <form onSubmit={(e) => new OpenAI({ apiKey: e.currentTarget.value, dangerouslyAllowBrowser: true })}><input id="key" />{label}</form>;
}
