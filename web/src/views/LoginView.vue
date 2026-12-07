<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { login, loginWithPasskey } from '@/api/auth'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { useAction } from '@/lib/useAction'
import { redirectOrHome } from '@/lib/redirect'
import { PasskeyError } from '@/lib/passkeyError'
import { cancelPasskeyCeremony, conditionalSupported } from '@/lib/webauthn'
import { session } from '@/api/session'
import { canRegister, emailFeature, instance, instanceName, passkeysFeature } from '@/stores/instance'

const route = useRoute()
const router = useRouter()
const username = ref('')
const password = ref('')
const { busy, error, run } = useAction()
const passkeyAction = useAction()

async function submit(): Promise<void> {
  const ok = await run(async () => {
    await login({ username: username.value.trim(), password: password.value })
    return true
  })
  if (ok) await router.replace(redirectOrHome(route.query.redirect))
}

async function signInWithPasskey(): Promise<void> {
  const ok = await passkeyAction.run(async () => {
    try {
      await loginWithPasskey(false)
    } catch (e) {
      // Dismissing the sheet is not an error worth showing.
      if (e instanceof PasskeyError && e.reason === 'cancelled') return false
      throw e
    }
    return true
  })
  if (ok) await router.replace(redirectOrHome(route.query.redirect))
}

// The autofill request waits in the background, so it must not hold the busy flag of the button.
async function autofillSignIn(): Promise<void> {
  try {
    await loginWithPasskey(true)
  } catch {
    return // cancelled by another ceremony or by leaving the page, or the browser has no passkey to offer
  }
  await router.replace(redirectOrHome(route.query.redirect))
}

// Conditional UI: the browser offers the account's passkeys in the username field's autofill, so
// a returning user can sign in without clicking anything.
let conditionalStarted = false
watch(
  passkeysFeature,
  async (on) => {
    if (!on || conditionalStarted || !(await conditionalSupported())) return
    conditionalStarted = true
    void autofillSignIn()
  },
  { immediate: true },
)
onBeforeUnmount(cancelPasskeyCeremony)
</script>

<template>
  <section class="card card-narrow" aria-labelledby="login-title">
    <div class="auth-intro">
      <h1 id="login-title">{{ instanceName }}</h1>
      <p v-if="instance?.description" class="muted">{{ instance.description }}</p>
    </div>
    <h2 class="sr-only">{{ $t('login.title') }}</h2>
    <form @submit.prevent="submit">
      <FormField :label="$t('field.username')">
        <template #default="{ id }">
          <input :id="id" v-model="username" type="text" name="username" autocomplete="username webauthn" autocapitalize="off" spellcheck="false" required />
        </template>
      </FormField>
      <FormField :label="$t('field.password')">
        <template #default="{ id }">
          <input :id="id" v-model="password" type="password" name="password" autocomplete="current-password" required />
        </template>
      </FormField>
      <ErrorNote v-if="session.identityChanged" :message="$t('login.identityChanged')" kind="info" />
      <ErrorNote v-else-if="session.sessionExpired" :message="$t('login.sessionExpired')" kind="info" />
      <ErrorNote :message="error" />
      <button type="submit" class="btn btn-primary" style="width: 100%" :disabled="busy">
        {{ busy ? $t('login.submitting') : $t('login.submit') }}
      </button>
    </form>
    <template v-if="passkeysFeature">
      <p class="hint" style="text-align: center; margin: 0.75rem 0">{{ $t('login.or') }}</p>
      <ErrorNote :message="passkeyAction.error.value" />
      <button type="button" class="btn" style="width: 100%" :disabled="busy || passkeyAction.busy.value" @click="signInWithPasskey">
        {{ $t('login.passkey') }}
      </button>
    </template>
    <div class="auth-links">
      <span v-if="canRegister">
        {{ $t('login.noAccount') }}
        <RouterLink :to="{ name: 'register', query: route.query.redirect ? { redirect: route.query.redirect } : {} }">
          {{ $t('login.register') }}
        </RouterLink>
      </span>
      <RouterLink v-if="emailFeature" :to="{ name: 'forgot-password' }">{{ $t('login.forgot') }}</RouterLink>
    </div>
  </section>
</template>
