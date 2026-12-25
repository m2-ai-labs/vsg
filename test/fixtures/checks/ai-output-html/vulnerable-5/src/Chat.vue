<script setup>
import { useChat } from '@ai-sdk/vue';
import { renderMarkdown } from './lib/markdown';

const { messages } = useChat();
</script>

<template>
  <div v-for="message in messages" :key="message.id" v-html="renderMarkdown(message.content)"></div>
</template>
