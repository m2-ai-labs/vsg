import OpenAI from 'openai';
export function Panel(props: { apiKey: string }) {
  return <button onClick={() => new OpenAI({ apiKey: props.apiKey, dangerouslyAllowBrowser: true }).models.list()}>Go</button>;
}
