<script setup lang="ts">
// The welcome screen while no tab is open: add a server or import from the clients found on this computer.
import { computed } from 'vue'
import iconUrl from '../assets/icon.svg'
import { t } from '../i18n'
import AppIcon from '../ui/AppIcon.vue'
import { importCardText, useClientImport, type ImportSourceView } from '../features/client-import/client-import'
import { serverHooks } from '../features/servers/server-hooks'

const clientImport = useClientImport()
const sources = computed(() => clientImport.sources.filter(source => source.auto))

const cardClass = (source: ImportSourceView, index: number) => [
  `c${2 + (index % 3)}`,
  {
    done: source.total && !source.fresh && !source.locked,
    'has-new': source.fresh || source.locked,
  },
]
</script>

<template>
  <div id="empty" data-testid="empty-state">
    <div class="hero">
      <img class="logo" :src="iconUrl" alt="" />
      <h1>{{ t('empty.title') }}</h1>
      <p class="none">{{ t('empty.none') }}</p>
      <p class="sub">{{ t('empty.sub') }}</p>
      <div class="cards">
        <button id="card-add" class="card-btn c1" @click="serverHooks.edit(null)">
          <span class="ct"><AppIcon name="plus" /></span>
          <b>{{ t('card.add.t') }}</b><small>{{ t('card.add.d') }}</small>
        </button>
        <button
          v-for="(source, index) in sources"
          :key="source.id"
          type="button"
          class="card-btn card-import"
          :class="cardClass(source, index)"
          @click="clientImport.preview(source.id)"
        >
          <span class="ct"><AppIcon name="download" /></span>
          <b>{{ t('imp.card_t', { app: source.label }) }}</b><small>{{ importCardText(source) }}</small>
        </button>
      </div>
      <p class="tip">{{ t('empty.tip') }}</p>
    </div>
  </div>
</template>
