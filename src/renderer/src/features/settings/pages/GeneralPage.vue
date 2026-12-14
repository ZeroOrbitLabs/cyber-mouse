<script setup lang="ts">
// Language, theme, the folder of the configuration (not in the Mac App Store edition) and the notifications of the
// long tasks.
import { onMounted, ref } from 'vue'
import { LANGS, t } from '../../../i18n'
import { api } from '../../../services/api'
import { toast, toastError } from '../../../ui/toast'
import { useQuickActions } from '../../actions/actions-store'
import { useSavedPaths } from '../../explorer/saved-paths-store'
import { useServers } from '../../servers/servers-store'
import IconField from '../../../ui/settings/IconField.vue'
import SettingCheck from '../../../ui/settings/SettingCheck.vue'
import SettingField from '../../../ui/settings/SettingField.vue'
import type { SettingsDraft } from '../settings-draft'
import { THEME_IDS } from '../theme'

const draft = defineModel<SettingsDraft>({ required: true })

async function browse(): Promise<void> {
  const dir = await api.invoke('settings:pick-config')
  if (dir) draft.value.configPath = dir
}
/** the Mac App Store edition keeps its configuration in its container */
const configPathShown = !__MAS__

const backupPassphrase = ref('')
const backupBusy = ref(false)
/** Six pronounceable words from a 3072-word space (~69 bits), generated locally. */
function generatePassphrase(): void {
  const onset = [
    'b',
    'd',
    'f',
    'g',
    'k',
    'l',
    'm',
    'n',
    'p',
    'r',
    's',
    't',
    'v',
    'z',
    'ch',
    'sh',
    'th',
    'br',
    'cr',
    'dr',
    'fl',
    'gr',
    'pl',
    'tr',
  ]
  const vowel = ['a', 'e', 'i', 'o', 'u', 'ai', 'ei', 'ou']
  const coda = ['b', 'd', 'f', 'g', 'k', 'l', 'm', 'n', 'p', 'r', 's', 't', 'v', 'z', 'nd', 'st']
  const pick = (list: string[]) => {
    const limit = Math.floor(0x100000000 / list.length) * list.length
    let value = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0
    while (value >= limit) value = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0
    return list[value % list.length] ?? ''
  }
  backupPassphrase.value = Array.from({ length: 6 }, () => pick(onset) + pick(vowel) + pick(coda)).join('-')
}
onMounted(generatePassphrase)
async function copyPassphrase(): Promise<void> {
  await navigator.clipboard.writeText(backupPassphrase.value)
  toast(t('backup.copied'), false, 6000)
}
async function exportBackup(): Promise<void> {
  backupBusy.value = true
  try {
    const result = await api.invoke('backup:export-encrypted', backupPassphrase.value)
    if (result) toast(t('backup.exported'), false, 6000)
  } catch (error) {
    toastError(error)
  } finally {
    backupBusy.value = false
  }
}
async function importBackup(): Promise<void> {
  backupBusy.value = true
  try {
    const result = await api.invoke('backup:import-encrypted', backupPassphrase.value)
    if (!result) return
    const servers = useServers()
    servers.servers = result.servers
    servers.groups = result.groups
    useQuickActions().actions = result.actions
    useSavedPaths().paths = result.paths
    toast(t('config.imported', { ...result.added, skipped: result.skipped }), false, 8000)
  } catch (error) {
    toastError(error)
  } finally {
    backupBusy.value = false
  }
}
</script>

<template>
  <SettingField :title="t('settings.lang')">
    <IconField icon="globe" select>
      <select v-model="draft.lang" class="lsel full">
        <option v-for="(label, code) in LANGS" :key="code" :value="code">{{ label }}</option>
      </select>
    </IconField>
  </SettingField>
  <SettingField :title="t('settings.theme')">
    <IconField icon="palette" select>
      <select v-model="draft.theme" class="lsel full">
        <option v-for="id in THEME_IDS" :key="id" :value="id">{{ t('theme.' + id) }}</option>
      </select>
    </IconField>
  </SettingField>
  <SettingField v-if="configPathShown" :title="t('settings.config_path')" :help="t('settings.config_help')">
    <IconField icon="folder">
      <input v-model="draft.configPath" type="text" :placeholder="t('settings.config_path_ph')" spellcheck="false" />
      <template #trailing>
        <button type="button" class="se-trail" @click="browse">{{ t('settings.browse') }}</button>
      </template>
    </IconField>
  </SettingField>
  <SettingCheck v-model="draft.notifyLongTasks" :title="t('notify.setting')" :help="t('notify.setting_help')" />
  <SettingCheck
    v-model="draft.biometricLock"
    :title="t('settings.biometric_lock')"
    :help="t('settings.biometric_lock_help')"
  />
  <SettingCheck
    v-model="draft.keepPassphrasesAfterSleep"
    :title="t('settings.keep_passphrases')"
    :help="t('settings.keep_passphrases_help')"
  />
  <SettingField :title="t('backup.title')" :help="t('backup.help')">
    <IconField icon="lock">
      <input v-model="backupPassphrase" type="text" :placeholder="t('backup.passphrase')" autocomplete="new-password" />
    </IconField>
    <div class="backup-actions">
      <button type="button" class="se-trail" :disabled="backupBusy" @click="exportBackup">
        {{ t('backup.export') }}
      </button>
      <button type="button" class="se-trail" :disabled="backupBusy" @click="importBackup">
        {{ t('backup.import') }}
      </button>
      <button type="button" class="se-trail" :disabled="backupBusy" @click="generatePassphrase">
        {{ t('backup.generate') }}
      </button>
      <button type="button" class="se-trail" :disabled="backupBusy" @click="copyPassphrase">
        {{ t('backup.copy') }}
      </button>
    </div>
  </SettingField>
</template>

<style scoped>
.backup-actions {
  display: flex;
  gap: 8px;
  margin-top: 8px;
}
</style>
