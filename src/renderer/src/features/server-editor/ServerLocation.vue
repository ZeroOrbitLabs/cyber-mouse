<script setup lang="ts">
// Where the server is kept (shown in the editor's head for SSH servers when signed in).
import AppIcon from '../../ui/AppIcon.vue'
import { t } from '../../i18n'
import { editorText } from './editor-texts'
import { injectServerEditor } from './use-server-editor'

const { scope } = injectServerEditor()
</script>

<template>
  <div class="server-location">
    <div class="server-location-choices" role="radiogroup" :aria-label="t('space.location')">
      <label v-for="choice in scope.choices.value" :key="choice.value">
        <input
          type="radio"
          name="server-location"
          :value="choice.value"
          :checked="scope.mode.value === choice.value"
          :disabled="choice.disabled"
          @change="scope.setMode(choice.value)"
        />
        <span class="se-loc-ic"><AppIcon :name="choice.icon" /></span>
        <span>{{ choice.label }}</span>
      </label>
    </div>
    <small>{{ editorText(scope.mode.value) }}</small>
  </div>
</template>
