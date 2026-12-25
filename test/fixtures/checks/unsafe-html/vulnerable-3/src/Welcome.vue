<script setup>
import { ref, onMounted } from 'vue';

const greeting = ref('');
onMounted(() => {
  const params = new URLSearchParams(window.location.search);
  greeting.value = params.get('message') || 'Hello';
});
</script>

<template>
  <div class="banner" v-html="greeting"></div>
</template>
