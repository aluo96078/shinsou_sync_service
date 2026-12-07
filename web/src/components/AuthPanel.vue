<script setup lang="ts">
import { computed, ref } from 'vue'
import { login, loginWithPasskey, register, registerWithPasskey } from '@/api/auth'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { t } from '@/i18n'
import { PasskeyError } from '@/lib/passkeyError'
import { useAction } from '@/lib/useAction'
import { passkeysSupported } from '@/lib/webauthn'
import {
  canRegister,
  passkeysFeature,
  passwordlessFeature,
  registrationMode,
  setupPending,
  verificationPolicy,
} from '@/stores/instance'

// Sign in or create an account inside the hand-off page. It only establishes the web session;
// the page decides what happens next. `done` carries the credential id when a passkey signed in.
const props = defineProps<{ initialMode: 'login' | 'register' }>()
const emit = defineEmits<{ done: [credentialId: string | null] }>()

const mode = ref<'login' | 'register'>(props.initialMode === 'register' && (canRegister.value || setupPending.value) ? 'register' : 'login')
const username = ref('')
const password = ref('')
const confirm = ref('')
const email = ref('')
const inviteCode = ref('')
const setupCode = ref('')
const method = ref<'password' | 'passkey'>('password')
const localError = ref<string | null>(null)
const { busy, error, run } = useAction()

const passkeyLogin = computed(() => passkeysFeature.value && passkeysSupported())
const passkeyRegister = computed(() => passwordlessFeature.value && passkeysSupported())
const usePasskey = computed(() => passkeyRegister.value && method.value === 'passkey')
const showInvite = computed(() => registrationMode.value === 'invite')
const emailRequired = computed(() => verificationPolicy.value === 'required')

async function submitLogin(): Promise<void> {
  const ok = await run(async () => {
    await login({ username: username.value.trim(), password: password.value })
    return true
  })
  if (ok) emit('done', null)
}

async function submitPasskeyLogin(): Promise<void> {
  const id = await run(async () => {
    try {
      return (await loginWithPasskey(false)).credentialId
    } catch (e) {
      if (e instanceof PasskeyError && e.reason === 'cancelled') return null
      throw e
    }
  })
  if (id) emit('done', id)
}

async function submitRegister(): Promise<void> {
  localError.value = null
  const account = {
    username: username.value.trim().toLowerCase(),
    email: email.value.trim() || null,
    inviteCode: showInvite.value ? inviteCode.value.trim() || null : null,
    setupCode: setupPending.value ? setupCode.value.trim() || null : null,
  }
  if (!usePasskey.value) {
    if (password.value.length < 8) return void (localError.value = t('validation.passwordShort'))
    if (password.value !== confirm.value) return void (localError.value = t('validation.passwordMismatch'))
  }
  const ok = await run(async () => {
    try {
      if (usePasskey.value) await registerWithPasskey(account)
      else await register({ ...account, password: password.value })
    } catch (e) {
      if (e instanceof PasskeyError && e.reason === 'cancelled') return false
      throw e
    }
    return true
  })
  if (ok) emit('done', null)
}
</script>

<template>
  <div>
    <form v-if="mode === 'login'" @submit.prevent="submitLogin">
      <h2>{{ $t('login.title') }}</h2>
      <FormField :label="$t('field.username')">
        <template #default="{ id }">
          <input :id="id" v-model="username" type="text" autocomplete="username" autocapitalize="off" spellcheck="false" required />
        </template>
      </FormField>
      <FormField :label="$t('field.password')">
        <template #default="{ id }">
          <input :id="id" v-model="password" type="password" autocomplete="current-password" required />
        </template>
      </FormField>
      <ErrorNote :message="error" />
      <button type="submit" class="btn btn-primary" style="width: 100%" :disabled="busy">{{ $t('login.submit') }}</button>
      <template v-if="passkeyLogin">
        <p class="hint" style="text-align: center; margin: 0.75rem 0">{{ $t('login.or') }}</p>
        <button type="button" class="btn" style="width: 100%" :disabled="busy" @click="submitPasskeyLogin">{{ $t('login.passkey') }}</button>
      </template>
      <p v-if="canRegister || setupPending" class="auth-links">
        <button type="button" class="btn btn-small btn-ghost" @click="mode = 'register'">{{ $t('appAuth.createAccount') }}</button>
      </p>
    </form>

    <form v-else @submit.prevent="submitRegister">
      <h2>{{ $t('register.title') }}</h2>
      <FormField :label="$t('field.username')" :hint="$t('hint.username')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="username" type="text" autocomplete="username" autocapitalize="off" spellcheck="false" pattern="[A-Za-z0-9_]{3,32}" required :aria-describedby="describedby" />
        </template>
      </FormField>
      <fieldset v-if="passkeyRegister" class="stack" style="border: 0; padding: 0; margin: 0 0 1rem">
        <legend style="font-weight: 600; margin-bottom: 0.25rem">{{ $t('register.method') }}</legend>
        <label class="check"><input v-model="method" type="radio" value="password" /><span>{{ $t('register.methodPassword') }}</span></label>
        <label class="check"><input v-model="method" type="radio" value="passkey" /><span>{{ $t('register.methodPasskey') }}</span></label>
      </fieldset>
      <template v-if="!usePasskey">
        <FormField :label="$t('field.password')" :hint="$t('hint.password')">
          <template #default="{ id, describedby }">
            <input :id="id" v-model="password" type="password" autocomplete="new-password" minlength="8" maxlength="256" required :aria-describedby="describedby" />
          </template>
        </FormField>
        <FormField :label="$t('field.confirmPassword')">
          <template #default="{ id }">
            <input :id="id" v-model="confirm" type="password" autocomplete="new-password" required />
          </template>
        </FormField>
      </template>
      <p v-else class="hint" style="margin-bottom: 1rem">{{ $t('register.passkeyHint') }}</p>
      <FormField :label="$t('field.email')" :optional="!emailRequired">
        <template #default="{ id }">
          <input :id="id" v-model="email" type="email" autocomplete="email" :required="emailRequired" />
        </template>
      </FormField>
      <FormField v-if="showInvite" :label="$t('field.inviteCode')">
        <template #default="{ id }">
          <input :id="id" v-model="inviteCode" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" />
        </template>
      </FormField>
      <FormField v-if="setupPending" :label="$t('field.setupCode')" :hint="$t('hint.setupCode')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="setupCode" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" required :aria-describedby="describedby" />
        </template>
      </FormField>
      <ErrorNote :message="localError ?? error" />
      <button type="submit" class="btn btn-primary" style="width: 100%" :disabled="busy">
        {{ usePasskey ? $t('register.submitPasskey') : $t('register.submit') }}
      </button>
      <p class="auth-links">
        <button type="button" class="btn btn-small btn-ghost" @click="mode = 'login'">{{ $t('register.signIn') }}</button>
      </p>
    </form>
  </div>
</template>
