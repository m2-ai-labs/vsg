import { createApp } from 'vue';
import { createRouter, createWebHistory } from 'vue-router';
import SearchResults from './views/SearchResults.vue';

const router = createRouter({
  history: createWebHistory(),
  routes: [{ path: '/search', component: SearchResults }],
});

createApp({ template: '<router-view />' }).use(router).mount('#app');
