<script setup lang="ts">
import { local } from './lib/local';
const ask = () => local.chat.completions.create({ model: 'llama3', messages: [{ role: 'user', content: 'hi' }] });
</script>

<template><button @click="ask">Ask</button></template>
