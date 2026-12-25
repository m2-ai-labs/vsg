<script>
  import { page } from '$app/stores';
  $: term = $page.url.searchParams.get('term');
  $: heading = 'You searched for ' + $page.url.searchParams.get('term');
</script>

<h2>{@html heading}</h2>
