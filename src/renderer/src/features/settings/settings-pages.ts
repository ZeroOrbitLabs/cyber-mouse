// The pages of the settings.
import { markRaw, shallowReactive, type Component } from 'vue'

export interface SettingsPage {
  name: string
  icon: string
  /** the i18n key of its title */
  label: string
  /** a page of another feature; the pages of the settings themselves have none */
  component?: Component
  /** the page edits settings saved with the dialog (v-model of the draft) */
  editsDraft?: boolean
}

const ORDER = [
  'general',
  'servers',
  'explorer',
  'terminal',
]

export const settingsPages = shallowReactive<SettingsPage[]>([
  { name: 'general', icon: 'cog', label: 'settings.tab.general' },
  { name: 'servers', icon: 'server', label: 'settings.tab.servers' },
  { name: 'explorer', icon: 'folder', label: 'settings.tab.explorer' },
  { name: 'terminal', icon: 'terminal', label: 'settings.tab.terminal' },
])

export function addSettingsPage(page: SettingsPage): void {
  if (settingsPages.some(p => p.name === page.name)) return
  settingsPages.push({ ...page, component: page.component && markRaw(page.component) })
  settingsPages.sort((a, b) => ORDER.indexOf(a.name) - ORDER.indexOf(b.name))
}
