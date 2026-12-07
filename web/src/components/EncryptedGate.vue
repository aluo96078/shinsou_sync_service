<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import E2eeCaveat from '@/components/E2eeCaveat.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { useAction } from '@/lib/useAction'
import { passkeysSupported } from '@/lib/webauthn'
import { e2eeInfo, loadE2ee, prfWrapIds, unlockWith, unlockWithPasskey } from '@/stores/e2ee'

type Method = 'recovery' | 'passphrase' | 'passkey'

const open = ref(false)
const method = ref<Method>('recovery')
const recoveryKey = ref('')
const passphrase = ref('')
const { busy, error, run, reset } = useAction()
const loadError = ref<string | null>(null)

const wraps = computed(() => e2eeInfo.value?.keyring?.wraps ?? [])
const hasPassphrase = computed(() => wraps.value.some((w) => w.type === 'passphrase'))
const hasPasskey = computed(() => prfWrapIds(e2eeInfo.value).length > 0 && passkeysSupported())
const mode = computed(() => e2eeInfo.value?.encryption)

onMounted(async () => {
  try {
    await loadE2ee()
  } catch {
    loadError.value = null // the unlock attempt reports the real error
  }
})

function show(): void {
  open.value = true
  reset()
}

async function submit(): Promise<void> {
  await run(async () => {
    if (method.value === 'recovery') await unlockWith({ type: 'recovery', recoveryKey: recoveryKey.value })
    else if (method.value === 'passphrase') await unlockWith({ type: 'passphrase', passphrase: passphrase.value })
    else await unlockWithPasskey()
    recoveryKey.value = ''
    passphrase.value = ''
  })
}
</script>

<template>
  <section class="empty-state" aria-labelledby="enc-title">
    <h2 id="enc-title">{{ $t('e2ee.gate.title') }}</h2>
    <p>{{ $t(mode === 'e2ee_blinded' ? 'e2ee.gate.bodyBlinded' : 'e2ee.gate.body') }}</p>
    <ErrorNote :message="loadError" />
    <button v-if="!open" type="button" class="btn btn-primary" @click="show">{{ $t('e2ee.gate.unlock') }}</button>

    <form v-else class="stack" style="text-align: left; max-width: 32rem; margin: 1rem auto 0" @submit.prevent="submit">
      <E2eeCaveat :kind="method === 'passkey' ? 'prf' : 'unlock'" />
      <fieldset class="stack" style="border: 0; padding: 0; margin: 0">
        <legend class="sr-only">{{ $t('e2ee.unlock.method') }}</legend>
        <label class="check"><input v-model="method" type="radio" value="recovery" /><span>{{ $t('e2ee.unlock.recovery') }}</span></label>
        <label v-if="hasPassphrase" class="check"><input v-model="method" type="radio" value="passphrase" /><span>{{ $t('e2ee.unlock.passphrase') }}</span></label>
        <label v-if="hasPasskey" class="check"><input v-model="method" type="radio" value="passkey" /><span>{{ $t('e2ee.unlock.passkey') }}</span></label>
      </fieldset>

      <FormField v-if="method === 'recovery'" :label="$t('e2ee.unlock.recoveryField')" :hint="$t('e2ee.unlock.recoveryHint')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="recoveryKey" type="text" class="mono" autocomplete="off" autocapitalize="characters" spellcheck="false" required :aria-describedby="describedby" />
        </template>
      </FormField>
      <FormField v-else-if="method === 'passphrase'" :label="$t('e2ee.unlock.passphraseField')" :hint="$t('e2ee.unlock.passphraseHint')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="passphrase" type="password" autocomplete="off" required :aria-describedby="describedby" />
        </template>
      </FormField>
      <p v-else class="muted">{{ $t('e2ee.unlock.passkeyHint') }}</p>

      <ErrorNote :message="error" />
      <p v-if="busy && method === 'passphrase'" class="hint" role="status"><span class="spinner" aria-hidden="true"></span> {{ $t('e2ee.unlock.slow') }}</p>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary" :disabled="busy">{{ busy ? $t('e2ee.unlock.working') : $t('e2ee.unlock.submit') }}</button>
        <button type="button" class="btn" :disabled="busy" @click="open = false">{{ $t('common.cancel') }}</button>
      </div>
    </form>
  </section>
</template>
