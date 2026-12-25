<script>
  import { page } from '$app/stores';
  import { escapeHtml } from '$lib/escape';

  $: term = $page.url.searchParams.get('q') ?? '';
  $: summary = `No pages matched <mark>${escapeHtml(term)}</mark>.`;
</script>

<p>{@html summary}</p>
