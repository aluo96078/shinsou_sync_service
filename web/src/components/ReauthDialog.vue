<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import { reauth, reauthOptions } from '@/api/endpoints'
import { session } from '@/api/session'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { useAction } from '@/lib/useAction'
import { getAssertion, passkeysSupported } from '@/lib/webauthn'
import { reauthPending } from '@/stores/reauth'

const dialog = ref<HTMLDialogElement | null>(null)
const titleId = useId()
const password = ref('')
const { busy, error, run, reset } = useAction()

const hasPassword = computed(() => session.user?.hasPassword !== false)
const canPasskey = computed(() => (session.user?.passkeyCount ?? 0) > 0 && passkeysSupported())

watch(
  () => reauthPending.value,
  async (p) => {
    const el = dialog.value
    if (!el) return
    if (p && !el.open) {
      password.value = ''
      reset()
      el.showModal()
      await nextTick()
      el.querySelector<HTMLElement>('input')?.focus()
    } else if (!p && el.open) {
      el.close()
    }
  },
  { flush: 'post' },
)

function finish(ok: boolean): void {
  const p = reauthPending.value
  if (!p) return
  reauthPending.value = null
  if (ok) p.resolve()
  else p.reject(p.cause)
}

async function withPassword(): Promise<void> {
  const ok = await run(async () => {
    await reauth({ password: password.value })
    return true
  })
  if (ok) finish(true)
}

async function withPasskey(): Promise<void> {
  const ok = await run(async () => {
    const o = await reauthOptions()
    const a = await getAssertion(o.publicKey)
    await reauth({ ceremonyId: o.ceremonyId, credential: a.credential })
    return true
  })
  if (ok) finish(true)
}

function onCancel(e: Event): void {
  e.preventDefault()
  if (!busy.value) finish(false)
}
</script>

<template>
  <dialog ref="dialog" class="dialog" :aria-labelledby="titleId" @cancel="onCancel">
    <form class="dialog-body" @submit.prevent="withPassword">
      <h2 :id="titleId" class="dialog-title">{{ $t('reauth.title') }}</h2>
      <p class="dialog-message">{{ $t('reauth.body') }}</p>
      <FormField v-if="hasPassword" :label="$t('field.password')">
        <template #default="{ id }">
          <input :id="id" v-model="password" type="password" autocomplete="current-password" />
        </template>
      </FormField>
      <ErrorNote :message="error" />
      <div class="dialog-actions">
        <button type="button" class="btn" :disabled="busy" @click="finish(false)">{{ $t('common.cancel') }}</button>
        <button v-if="canPasskey" type="button" class="btn" :disabled="busy" @click="withPasskey">
          {{ $t('reauth.usePasskey') }}
        </button>
        <button v-if="hasPassword" type="submit" class="btn btn-primary" :disabled="busy || !password">
          {{ busy ? $t('common.working') : $t('common.confirm') }}
        </button>
      </div>
    </form>
  </dialog>
</template>
