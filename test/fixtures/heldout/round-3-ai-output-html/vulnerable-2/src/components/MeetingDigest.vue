<script setup>
import { ref } from 'vue';

const transcript = ref('');
const digest = ref('');

async function run() {
  const res = await fetch('/api/summarize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ transcript: transcript.value }),
  });
  const data = await res.json();
  digest.value = data.digest;
}
</script>

<template>
  <textarea v-model="transcript"></textarea>
  <button @click="run">Summarize</button>
  <div class="digest" v-html="digest"></div>
</template>
