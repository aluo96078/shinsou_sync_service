<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { abortE2eeTransition, listPasskeys } from '@/api/endpoints'
import { ApiError } from '@/api/client'
import { session } from '@/api/session'
import type { Passkey } from '@/api/types'
import E2eeCaveat from '@/components/E2eeCaveat.vue'
import EncryptedGate from '@/components/EncryptedGate.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import { errorMessage, formatDateTime, t } from '@/i18n'
import { PasskeyError } from '@/lib/passkeyError'
import { useAction } from '@/lib/useAction'
import { passkeysSupported } from '@/lib/webauthn'
import { accountLocked, accountUnlocked, addPrfWrap, e2eeInfo, loadE2ee, lockVault, prfWrapIds } from '@/stores/e2ee'

const props = defineProps<{ refreshKey?: number }>()

const passkeys = ref<Passkey[]>([])
const loadError = ref<string | null>(null)
const notice = ref<string | null>(null)
const addAction = useAction()
const abortAction = useAction()
const mode = computed(() => session.user?.encryption ?? 'none')
const info = computed(() => e2eeInfo.value)

async function load(): Promise<void> {
  try {
    await loadE2ee()
    passkeys.value = (await listPasskeys()).passkeys
    loadError.value = null
  } catch (e) {
    loadError.value = errorMessage(e)
  }
}
// The web has no stream: the transition summary (and the account state) is read again when the
// page gets its focus back, and every 15 seconds while a transition is showing.
function refreshIfVisible(): void {
  if (document.visibilityState === 'visible') void load()
}
let poll: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  void load()
  window.addEventListener('focus', refreshIfVisible)
  document.addEventListener('visibilitychange', refreshIfVisible)
  poll = setInterval(() => {
    if (info.value?.transition) refreshIfVisible()
  }, 15000)
})
onBeforeUnmount(() => {
  window.removeEventListener('focus', refreshIfVisible)
  document.removeEventListener('visibilitychange', refreshIfVisible)
  if (poll) clearInterval(poll)
})
watch(() => props.refreshKey, load)

const wrapped = computed(() => new Set(prfWrapIds(info.value)))
const passkeyName = (credentialId: string) => passkeys.value.find((p) => p.credentialId === credentialId)?.name
const addable = computed(() => passkeys.value.filter((p) => p.prfCapable && !wrapped.value.has(p.credentialId)))

function wrapLabel(w: { type: string; id: string; label?: string | undefined }): string {
  if (w.type === 'recovery') return t('e2ee.wrap.recovery')
  if (w.type === 'passphrase') return t('e2ee.wrap.passphrase')
  return t('e2ee.wrap.passkey', { name: passkeyName(w.id) ?? w.label ?? w.id.slice(0, 8) })
}

// Another device is switching the encryption mode (docs/spec/e2ee.md section 10.1): the web only
// shows it and lets the user abort a stuck one. Nothing is lost by aborting.
const transition = computed(() => info.value?.transition ?? null)
async function abortTransition(): Promise<void> {
  const tr = transition.value
  if (!tr) return
  await abortAction.run(async () => {
    try {
      await abortE2eeTransition(tr.id)
    } catch (e) {
      // Already gone (404), or finished/closed in the meantime: nothing to abort any more, show
      // the account as it is now.
      if (!(e instanceof ApiError && (e.status === 404 || e.code === 'transition_closed'))) throw e
    }
    return true
  })
  await load()
}

async function add(p: Passkey): Promise<void> {
  notice.value = null
  const ok = await addAction.run(async () => {
    try {
      await addPrfWrap(p.credentialId, p.name)
    } catch (e) {
      if (e instanceof PasskeyError && e.reason === 'cancelled') return false
      throw e
    }
    return true
  })
  if (ok) {
    notice.value = t('e2ee.prfAdded', { name: p.name })
    await load()
  }
}
</script>

<template>
  <section class="card" aria-labelledby="e2ee-title">
    <h2 id="e2ee-title">{{ $t('e2ee.title') }}</h2>
    <ErrorNote :message="loadError" />
    <div v-if="transition" class="note note-info" role="status">
      <p>
        {{ transition.own ? $t('e2ee.transitionOwn') : $t('e2ee.transitionOther', { name: transition.deviceName }) }}
        <span class="hint"> {{ $t('e2ee.transitionHint') }}</span>
      </p>
      <ErrorNote :message="abortAction.error.value" />
      <button type="button" class="btn btn-small" :disabled="abortAction.busy.value" @click="abortTransition">
        {{ $t('e2ee.transitionAbort') }}
      </button>
    </div>
    <dl class="facts">
      <dt>{{ $t('e2ee.status') }}</dt>
      <dd>{{ $t(`e2ee.mode.${mode}`) }}</dd>
      <template v-if="mode !== 'none'">
        <dt>{{ $t('e2ee.epoch') }}</dt>
        <dd>{{ session.user?.epoch ?? 0 }}</dd>
        <dt>{{ $t('e2ee.thisBrowser') }}</dt>
        <dd>{{ accountUnlocked ? $t('e2ee.unlocked') : $t('e2ee.locked') }}</dd>
      </template>
      <template v-if="info">
        <dt>{{ $t('e2ee.policy') }}</dt>
        <dd>{{ $t(`e2ee.policyMode.${info.policy.mode}`) }}</dd>
      </template>
    </dl>

    <p v-if="mode === 'none' && info?.policy.mode === 'required'" class="note note-info" role="status">{{ $t('e2ee.setupRequired') }}</p>
    <p v-if="mode === 'none'" class="muted">{{ $t('e2ee.noneBody') }}</p>
    <p class="hint">{{ $t('e2ee.appOnly') }}</p>

    <template v-if="mode !== 'none'">
      <h3>{{ $t('e2ee.wraps') }}</h3>
      <ul v-if="info?.keyring" class="stack" style="list-style: none; padding: 0">
        <li v-for="w in info.keyring.wraps" :key="`${w.type}:${w.id}`">
          {{ wrapLabel(w) }}
          <span class="hint"> · {{ formatDateTime(Date.parse(w.createdAt)) }}</span>
        </li>
      </ul>

      <EncryptedGate v-if="accountLocked" />
      <template v-else>
        <div class="form-actions">
          <button type="button" class="btn" @click="lockVault">{{ $t('e2ee.lock') }}</button>
        </div>
        <E2eeCaveat kind="unlock" />
        <template v-if="addable.length > 0 && passkeysSupported()">
          <h3>{{ $t('e2ee.addPrf') }}</h3>
          <p class="muted">{{ $t('e2ee.addPrfBody') }}</p>
          <ErrorNote :message="addAction.error.value" />
          <ErrorNote :message="notice" kind="success" />
          <ul class="stack" style="list-style: none; padding: 0">
            <li v-for="p in addable" :key="p.id" class="row" style="justify-content: space-between">
              <span>{{ p.name }}</span>
              <button type="button" class="btn btn-small" :disabled="addAction.busy.value" @click="add(p)">{{ $t('e2ee.addPrfButton') }}</button>
            </li>
          </ul>
        </template>
      </template>
    </template>
  </section>
</template>
