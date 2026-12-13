<script setup lang="ts">
// The window: the sidebar, the tabs and their views (or the welcome screen), the account button, and the layers
// shared by every feature (menu, dialogs, toast).
import DialogHost from './ui/dialogs/DialogHost.vue'
import ContextMenu from './ui/menu/ContextMenu.vue'
import ToastHost from './ui/ToastHost.vue'
import AppSidebar from './layout/AppSidebar.vue'
import EmptyState from './layout/EmptyState.vue'
import { headerButtons } from './layout/header-buttons'
import { onMounted, ref } from 'vue'
import { t } from './i18n'
import { api } from './services/api'
import { useSettings } from './features/settings/settings-store'
import { useTabs } from './features/tabs/tabs-store'
import WorkspaceTabs from './features/tabs/WorkspaceTabs.vue'

const tabs = useTabs()
const settingsStore = useSettings()
const locked = ref(false)
const plaintextConfig = ref(false)

async function unlock(): Promise<void> {
  if (await api.invoke('security:unlock')) locked.value = false
}
onMounted(async () => {
  if (!settingsStore.loaded) await settingsStore.load()
  const storage = await api.invoke('security:storage-status').catch(() => null)
  plaintextConfig.value = !!storage && !storage.keychain
  if (settingsStore.settings.biometricLock && (await api.invoke('security:biometric-available'))) {
    locked.value = true
    void unlock()
  }
})
</script>

<template>
  <div v-if="plaintextConfig" class="plaintext-banner" role="alert">{{ t('security.plaintext_banner') }}</div>
  <AppSidebar />
  <main>
    <div class="workspace-menu">
      <WorkspaceTabs />
      <nav class="workspace-actions" aria-label="Account">
        <component :is="button" v-for="(button, index) in headerButtons" :key="index" />
      </nav>
    </div>
    <div id="panes">
      <EmptyState v-if="!tabs.tabs.length" />
      <component
        :is="tab.view"
        v-for="tab in tabs.tabs"
        v-show="tab.id === tabs.activeId"
        :key="tab.id"
        v-bind="tab.props"
        :tab-id="tab.id"
        :active="tab.id === tabs.activeId"
      />
    </div>
  </main>
  <ContextMenu />
  <DialogHost />
  <ToastHost />
  <div v-if="locked" class="app-lock">
    <div class="app-lock-card">
      <h2>{{ t('lock.title') }}</h2>
      <button type="button" @click="unlock">{{ t('lock.unlock') }}</button>
    </div>
  </div>
</template>

<style scoped>
.plaintext-banner {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  z-index: 9999;
  padding: 8px 14px;
  background: #8a5a00;
  color: #fff;
  font-size: 13px;
  text-align: center;
}
.app-lock {
  position: fixed;
  inset: 0;
  z-index: 10000;
  display: grid;
  place-items: center;
  background: var(--bg);
}
.app-lock-card {
  text-align: center;
}
.app-lock-card button {
  padding: 10px 22px;
  border: 0;
  border-radius: 10px;
  background: var(--accent);
  color: var(--on-accent);
  cursor: pointer;
  font-size: 15px;
}
</style>
