<script setup>
import { computed } from 'vue';
import { useRoute } from 'vue-router';

const route = useRoute();

const heading = computed(() => {
  const term = route.query.q || 'everything';
  return `Showing results for <strong>${term}</strong>`;
});
</script>

<template>
  <section>
    <h2 v-html="heading"></h2>
  </section>
</template>
