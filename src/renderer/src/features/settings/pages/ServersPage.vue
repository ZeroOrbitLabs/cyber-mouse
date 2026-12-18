<script setup lang="ts">
// Restore the connections at launch, and what happens when a server opens (each server can have its own choice).
import { t } from '../../../i18n'
import SettingCheck from '../../../ui/settings/SettingCheck.vue'
import type { SettingsDraft } from '../settings-draft'

const draft = defineModel<SettingsDraft>({ required: true })
</script>

<template>
  <SettingCheck
    v-model="draft.restoreConnections"
    :title="t('settings.restore_connections')"
    :help="t('settings.restore_help')"
  />
  <b class="settings-subtitle">{{ t('launch.title') }}</b>
  <SettingCheck
    v-model="draft.autoTerminal"
    :title="t('launch.auto_terminal')"
    :help="t('launch.auto_terminal_help')"
  />
  <div class="settings-aside">{{ t('launch.per_server') }}</div>
</template>
