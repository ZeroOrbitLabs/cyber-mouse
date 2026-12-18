<script setup lang="ts">
// Behaviour of one server when it opens: automatic terminal, terminal log, SSH agent forwarding.
// (Quick actions were removed in 2.5.15.)
import type { LaunchPreferences } from '@shared/settings/types'
import { t } from '../../i18n'
import SettingCheck from '../../ui/settings/SettingCheck.vue'

const launch = defineModel<LaunchPreferences>({ required: true })
</script>

<template>
  <SettingCheck
    v-model="launch.autoTerminal"
    :title="t('launch.auto_terminal')"
    :help="t('launch.auto_terminal_help')"
  />
  <SettingCheck v-model="launch.termLog as boolean" :title="t('termlog.title')" :help="t('termlog.all_help')" />
  <SettingCheck
    v-model="launch.agentForward as boolean"
    :title="t('launch.agent_forward')"
    :help="t('launch.agent_forward_help')"
  />
</template>
