<script setup>
import { ref, computed } from 'vue';
import axios from 'axios';
import sanitizeHtml from 'sanitize-html';

const user = ref({ bio: '' });
axios.get('/api/me').then((res) => { user.value = res.data; });
const bio = computed(() => sanitizeHtml(user.value.bio));
</script>

<template>
  <p v-html="$t('profile.help')"></p>
  <div v-html="bio"></div>
</template>
