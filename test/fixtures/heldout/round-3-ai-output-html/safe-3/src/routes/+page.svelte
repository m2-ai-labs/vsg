<script>
  import MarkdownIt from 'markdown-it';

  const md = new MarkdownIt({ linkify: true });
  let prompt = '';
  let reply = '';

  async function ask() {
    const res = await fetch('/api/generate', { method: 'POST', body: JSON.stringify({ prompt }) });
    reply = (await res.json()).reply;
  }
</script>

<input bind:value={prompt} />
<button on:click={ask}>Ask</button>
<div>{@html md.render(reply)}</div>
