<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { logout } from '@/api/auth'
import {
  appAuthComplete,
  listPasskeys,
  passkeyRegisterOptions,
  passkeyRegisterVerify,
  reauthOptions,
} from '@/api/endpoints'
import { session } from '@/api/session'
import AuthPanel from '@/components/AuthPanel.vue'
import E2eeCaveat from '@/components/E2eeCaveat.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { b64uDecode, getSodium, kPrfFromOutput, sealPrf } from '@/e2ee'
import { t } from '@/i18n'
import { parseAppAuthQuery, safeRedirectTarget, type AppAuthRequest } from '@/lib/appAuth'
import { handoffDevice } from '@/lib/handoffCapture'
import { PasskeyError } from '@/lib/passkeyError'
import { useAction } from '@/lib/useAction'
import { cancelPasskeyCeremony, createCredential, getAssertion, passkeysSupported, type Assertion } from '@/lib/webauthn'
import { loadE2ee, prfWrapIds } from '@/stores/e2ee'
import { instanceName } from '@/stores/instance'
import { withReauth } from '@/stores/reauth'

// Browser hand-off for the app (docs/spec/passkey.md section 10). Nothing here navigates anywhere
// but the redirect_uri that parseAppAuthQuery validated, and the PRF output only ever leaves this
// page sealed to the app's one-time key.
const route = useRoute()
// The device parameter was taken out of the address before the router started (lib/handoffCapture);
// it is read from memory here, so it survives the redirect to the sign-in page and back.
const initial = parseAppAuthQuery((name) => {
  if (name === 'device') return handoffDevice() ?? undefined
  const v = route.query[name]
  return Array.isArray(v) ? v[0] : v
})
const parsed = computed(() => initial)
const req = computed<AppAuthRequest | null>(() => (parsed.value.ok ? parsed.value.request : null))

const user = computed(() => session.user)
const origin = window.location.origin
const { busy, error, run, reset } = useAction()
const target = ref<string | null>(null)
const prfAck = ref(false)
const enrollName = ref('')
const signedInWith = ref<string | null>(null)

// For login: whether the account's keyring has a PRF wrap the passkey in this browser can answer.
const prfWrapCandidates = ref<string[]>([])
const prfChecked = ref(false)
const supported = passkeysSupported()

const intentTitle = computed(() => (req.value ? t(`appAuth.intent.${req.value.intent}`) : ''))
const needsPrfStep = computed(() => req.value?.intent === 'prf')
const offersLoginPrf = computed(
  () => req.value?.intent === 'login' && req.value.epk !== null && prfWrapCandidates.value.length > 0 && supported,
)

watch(
  () => [user.value?.id, req.value?.intent] as const,
  async ([id]) => {
    prfWrapCandidates.value = []
    prfChecked.value = false
    if (!id || req.value?.intent !== 'login' || !req.value.epk) {
      prfChecked.value = true
      return
    }
    try {
      const info = await loadE2ee()
      prfWrapCandidates.value = info.encryption !== 'none' ? prfWrapIds(info) : []
    } catch {
      prfWrapCandidates.value = []
    } finally {
      prfChecked.value = true
    }
  },
  { immediate: true },
)
onBeforeUnmount(cancelPasskeyCeremony)

function onSignedIn(credentialId: string | null): void {
  signedInWith.value = credentialId
  reset()
}

async function switchAccount(): Promise<void> {
  await run(async () => {
    await logout()
    return true
  })
}

/** Asks the server for the code and sends the browser to the app. */
async function complete(extra: { ceremonyId?: string; credential?: Record<string, unknown>; sealedPrf?: string }): Promise<void> {
  const r = req.value
  if (!r) return
  const res = await withReauth(() =>
    appAuthComplete({
      intent: r.intent,
      redirectUri: r.redirectUri,
      codeChallenge: r.codeChallenge,
      state: r.state,
      device: r.device,
      ...extra,
    }),
  )
  const next = safeRedirectTarget(res.redirectUrl, r.redirectUri)
  if (!next) throw new Error('unexpected redirect target')
  target.value = next
  window.location.assign(next)
}

/**
 * Second touch of the authenticator: the assertion over the account's PRF salt (the reauth options
 * carry it). The result is turned into K_prf and sealed to the app's key right here.
 */
async function prfAssertion(allowCredentialIds?: readonly string[]): Promise<{ options: { ceremonyId: string }; assertion: Assertion; sealed: string | null }> {
  const r = req.value
  const options = await reauthOptions('app_auth')
  const assertion = await getAssertion(options.publicKey, allowCredentialIds ? { allowCredentialIds } : {})
  let sealed: string | null = null
  if (r?.epk && assertion.prfOutput) {
    await getSodium()
    const kPrf = kPrfFromOutput(assertion.prfOutput)
    sealed = sealPrf(b64uDecode(assertion.credentialId), kPrf, r.epk)
    kPrf.fill(0)
    assertion.prfOutput.fill(0)
  }
  return { options, assertion, sealed }
}

async function guarded(fn: () => Promise<void>): Promise<void> {
  await run(async () => {
    try {
      await fn()
    } catch (e) {
      if (e instanceof PasskeyError && e.reason === 'cancelled') return false
      throw e
    }
    return true
  })
}

// reauth：只要一次 Passkey 斷言（不帶 PRF、不需要 epk），斷言本身就是確認。
const reauth = () =>
  guarded(async () => {
    const options = await reauthOptions('app_auth')
    const assertion = await getAssertion(options.publicKey)
    assertion.prfOutput?.fill(0)
    await complete({ ceremonyId: options.ceremonyId, credential: assertion.credential })
  })

const continuePlain = () => guarded(() => complete({}))

const continueWithPrf = () =>
  guarded(async () => {
    const { options, assertion, sealed } = await prfAssertion(prfWrapCandidates.value)
    if (!sealed) throw new PasskeyError('no_prf')
    await complete({ ceremonyId: options.ceremonyId, credential: assertion.credential, sealedPrf: sealed })
  })

const sendPrf = () =>
  guarded(async () => {
    // The app wants a PRF key for a passkey that has no wrap yet: any PRF-capable passkey will do.
    const ids = (await listPasskeys()).passkeys.filter((p) => p.prfCapable).map((p) => p.credentialId)
    if (ids.length === 0) throw new PasskeyError('no_prf', t('appAuth.noPrfPasskey'))
    const { options, assertion, sealed } = await prfAssertion(ids)
    if (!sealed) throw new PasskeyError('no_prf')
    await complete({ ceremonyId: options.ceremonyId, credential: assertion.credential, sealedPrf: sealed })
  })

const enroll = () =>
  guarded(async () => {
    const created = await withReauth(async () => {
      const o = await passkeyRegisterOptions()
      const { credential } = await createCredential(o.publicKey)
      const name = enrollName.value.trim()
      return passkeyRegisterVerify({ ceremonyId: o.ceremonyId, credential, ...(name ? { name } : {}) })
    })
    // The assertion names the credential for the app; it also yields the PRF key when supported.
    const { options, assertion, sealed } = await prfAssertion([created.credentialId])
    await complete({
      ceremonyId: options.ceremonyId,
      credential: assertion.credential,
      ...(sealed ? { sealedPrf: sealed } : {}),
    })
  })
</script>

<template>
  <section class="card card-narrow" aria-labelledby="appauth-title">
    <div class="auth-intro">
      <h1 id="appauth-title">{{ $t('appAuth.title') }}</h1>
      <p class="muted">{{ instanceName }}</p>
    </div>

    <ErrorNote v-if="!req" :message="$t('appAuth.invalid')" />

    <template v-else>
      <dl class="facts">
        <dt>{{ $t('appAuth.app') }}</dt>
        <dd>Shinsou</dd>
        <dt>{{ $t('appAuth.device') }}</dt>
        <dd>{{ req.device.name }} ({{ $t(`platform.${req.device.platform}`) }}<template v-if="req.device.appVersion">, {{ req.device.appVersion }}</template>)</dd>
        <dt>{{ $t('appAuth.server') }}</dt>
        <dd class="mono">{{ origin }}</dd>
        <dt>{{ $t('appAuth.request') }}</dt>
        <dd>{{ intentTitle }}</dd>
      </dl>
      <p class="hint">{{ $t('appAuth.reviewHint') }}</p>

      <template v-if="target">
        <ErrorNote :message="$t('appAuth.done')" kind="success" />
        <a class="btn btn-primary" :href="target">{{ $t('appAuth.returnToApp') }}</a>
      </template>

      <AuthPanel v-else-if="!user" :initial-mode="req.intent === 'register' ? 'register' : 'login'" @done="onSignedIn" />

      <template v-else>
        <p>
          {{ $t('appAuth.signedInAs', { username: user.username }) }}
          <button type="button" class="btn btn-small btn-ghost" :disabled="busy" @click="switchAccount">{{ $t('appAuth.notYou') }}</button>
        </p>

        <ErrorNote :message="error" />

        <!-- login / register -->
        <template v-if="req.intent === 'login' || req.intent === 'register'">
          <template v-if="offersLoginPrf">
            <p>{{ $t('appAuth.prfLoginBody') }}</p>
            <E2eeCaveat kind="prf" />
            <label class="check"><input v-model="prfAck" type="checkbox" /><span>{{ $t('appAuth.prfAck') }}</span></label>
            <div class="form-actions">
              <button type="button" class="btn btn-primary" :disabled="busy || !prfAck" @click="continueWithPrf">{{ $t('appAuth.continueWithPrf') }}</button>
              <button type="button" class="btn" :disabled="busy" @click="continuePlain">{{ $t('appAuth.continueWithout') }}</button>
            </div>
          </template>
          <div v-else class="form-actions">
            <button type="button" class="btn btn-primary" :disabled="busy || !prfChecked" @click="continuePlain">
              {{ busy ? $t('common.working') : $t('appAuth.allow') }}
            </button>
          </div>
        </template>

        <!-- prf: a key for a passkey the app wants to wrap -->
        <template v-else-if="needsPrfStep">
          <p>{{ $t('appAuth.prfBody') }}</p>
          <E2eeCaveat kind="prf" />
          <label class="check"><input v-model="prfAck" type="checkbox" /><span>{{ $t('appAuth.prfAck') }}</span></label>
          <p v-if="!supported" class="text-error">{{ $t('passkey.err.unsupported') }}</p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" :disabled="busy || !prfAck || !supported" @click="sendPrf">{{ $t('appAuth.sendPrf') }}</button>
          </div>
        </template>

        <!-- reauth: a single passkey assertion confirms the account -->
        <template v-else-if="req.intent === 'reauth'">
          <p>{{ $t('appAuth.reauthBody') }}</p>
          <p v-if="!supported" class="text-error">{{ $t('passkey.err.unsupported') }}</p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" :disabled="busy || !supported" @click="reauth">{{ $t('appAuth.reauthButton') }}</button>
          </div>
        </template>

        <!-- enroll: add a passkey for the account -->
        <template v-else>
          <p>{{ $t('appAuth.enrollBody') }}</p>
          <FormField :label="$t('passkeys.name')" optional>
            <template #default="{ id }">
              <input :id="id" v-model="enrollName" type="text" maxlength="64" autocomplete="off" />
            </template>
          </FormField>
          <E2eeCaveat v-if="req.epk" kind="prf" />
          <p v-if="!supported" class="text-error">{{ $t('passkey.err.unsupported') }}</p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" :disabled="busy || !supported" @click="enroll">{{ $t('appAuth.enrollButton') }}</button>
          </div>
        </template>
      </template>
    </template>
  </section>
</template>
