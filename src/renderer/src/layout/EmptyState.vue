<script setup lang="ts">
// The welcome screen while no tab is open: add a server.
import iconUrl from '../assets/icon.svg'
import { t } from '../i18n'
import AppIcon from '../ui/AppIcon.vue'
import { serverHooks } from '../features/servers/server-hooks'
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
      </div>
      <p class="tip">{{ t('empty.tip') }}</p>
    </div>
  </div>
</template>
