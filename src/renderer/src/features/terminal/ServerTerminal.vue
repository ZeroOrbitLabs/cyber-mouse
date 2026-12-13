<script setup lang="ts">
// The terminals under the explorers of a server tab.
import { watch } from 'vue'
import { setSessionMode, type ServerSession } from '../server-tab/server-session'
import { dockOf, openServerTerminal, setTerminalOpen } from './server-terminals'
import TerminalDock from './TerminalDock.vue'

const props = defineProps<{ session: ServerSession }>()

const dock = dockOf(props.session)
watch(
  () => dock.panes.length > 0,
  open => {
    setTerminalOpen(props.session, open)
    if (!open && props.session.mode === 'ssh') setSessionMode(props.session, 'sftp')
  },
)
// the SSH section: showing it opens a terminal if none is open yet
watch(
  () => props.session.mode,
  mode => {
    if (mode === 'ssh' && !dock.panes.length) openServerTerminal(props.session)
  },
  { immediate: true },
)
</script>

<template>
  <TerminalDock :dock="dock" :class="{ 'ssh-section': session.mode === 'ssh' }" />
</template>
