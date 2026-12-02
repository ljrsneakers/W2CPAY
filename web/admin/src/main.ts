import { createApp } from 'vue'
import { createPinia } from 'pinia'
import ElementPlus from 'element-plus'
import * as ElementPlusIconsVue from '@element-plus/icons-vue'

import 'element-plus/dist/index.css'
import '@/styles/main.css'

import App from './App.vue'
import { router } from './router'
import { useAuthStore } from './stores/auth'

const app = createApp(App)

// Pinia MUST be installed before the auth store is used (the router guard and
// the http auth-bridge both resolve the store).
const pinia = createPinia()
app.use(pinia)

// Wire the Axios interceptor <-> store bridge before the router (whose guard
// triggers the first refresh) or any request runs. This breaks the store<->http
// import cycle without either importing the other at module scope.
useAuthStore().connectHttp()

// Full Element Plus import — chosen for build reliability in the skeleton stage.
// TODO(perf): switch to on-demand (unplugin-vue-components + auto-import) later.
app.use(ElementPlus)
for (const [name, component] of Object.entries(ElementPlusIconsVue)) {
  app.component(name, component)
}

app.use(router)
app.mount('#app')
