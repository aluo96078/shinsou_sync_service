<script setup lang="ts">
withDefaults(defineProps<{ kind?: 'unlock' | 'prf' }>(), { kind: 'unlock' })
</script>

<template>
  <div class="note note-info" role="note">
    <strong>{{ $t('e2ee.caveat.title') }}</strong>
    <p style="margin: 0.25rem 0 0">{{ kind === 'prf' ? $t('e2ee.caveat.prf') : $t('e2ee.caveat.unlock') }}</p>
  </div>
</template>
