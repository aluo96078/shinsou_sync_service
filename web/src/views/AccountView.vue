<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { reloadMe } from '@/api/auth'
import { clearSession, session } from '@/api/session'
import {
  changeEmail,
  changePassword,
  deleteAccount,
  exportAccount,
  getUsage,
  removePassword,
  setPassword,
} from '@/api/endpoints'
import type { Usage } from '@/api/types'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import E2eeSection from '@/components/E2eeSection.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import PasskeySection from '@/components/PasskeySection.vue'
import { errorMessage, formatDate, formatNumber, formatPercent, t } from '@/i18n'
import { filenameFromDisposition } from '@/lib/contentDisposition'
import { useAction } from '@/lib/useAction'
import { useResendVerification } from '@/lib/useResend'
import { passkeysFeature, passwordlessFeature, verificationPolicy } from '@/stores/instance'
import { withReauth } from '@/stores/reauth'

const router = useRouter()
const user = computed(() => session.user)
// A passkey-only account has no password: sensitive changes ask for a fresh passkey confirmation
// (the reauth dialog) instead of a password field.
const hasPassword = computed(() => user.value?.hasPassword !== false)
const e2eeRefresh = ref(0)

// --- email -------------------------------------------------------------------------------------
const newEmail = ref('')
const emailPassword = ref('')
const emailAction = useAction()
const emailDone = ref<string | null>(null)
const resend = useResendVerification()
const canRemoveEmail = computed(() => !!user.value?.email && verificationPolicy.value !== 'required')

async function saveEmail(email: string | null): Promise<void> {
  emailDone.value = null
  const updated = await emailAction.run(() => withReauth(() => changeEmail(email, emailPassword.value)))
  if (updated) {
    session.user = updated
    emailPassword.value = ''
    newEmail.value = ''
    emailDone.value = email ? t('account.emailSaved') : t('account.emailRemoved')
  }
}

// --- password ----------------------------------------------------------------------------------
const curPassword = ref('')
const nextPassword = ref('')
const nextConfirm = ref('')
const pwLocalError = ref<string | null>(null)
const pwDone = ref<string | null>(null)
const pwAction = useAction()

async function savePassword(): Promise<void> {
  pwLocalError.value = null
  pwDone.value = null
  if (nextPassword.value.length < 8) {
    pwLocalError.value = t('validation.passwordShort')
    return
  }
  if (nextPassword.value !== nextConfirm.value) {
    pwLocalError.value = t('validation.passwordMismatch')
    return
  }
  const ok = await pwAction.run(async () => {
    if (hasPassword.value) await changePassword(curPassword.value, nextPassword.value)
    else await withReauth(() => setPassword(nextPassword.value))
    return true
  })
  if (ok) {
    curPassword.value = nextPassword.value = nextConfirm.value = ''
    pwDone.value = hasPassword.value ? t('account.passwordSaved') : t('account.passwordSet')
    await reloadMe()
    e2eeRefresh.value++
  }
}

// Passkey-only: drop the password (needs a passkey and the passwordless setting).
const removePwOpen = ref(false)
const removePwAction = useAction()
const canRemovePassword = computed(
  () => hasPassword.value && (user.value?.passkeyCount ?? 0) > 0 && passkeysFeature.value && passwordlessFeature.value,
)

async function confirmRemovePassword(): Promise<void> {
  const ok = await removePwAction.run(async () => {
    await withReauth(() => removePassword())
    return true
  })
  if (ok) {
    removePwOpen.value = false
    await reloadMe()
    pwDone.value = t('account.passwordRemoved')
  }
}

// --- usage -------------------------------------------------------------------------------------
const usage = ref<Usage | null>(null)
const usageError = ref<string | null>(null)
const KINDS = ['library', 'unit', 'progress', 'history', 'category', 'repository', 'setting', 'package'] as const

onMounted(async () => {
  try {
    usage.value = await getUsage()
  } catch (e) {
    usageError.value = errorMessage(e)
  }
})

const quota = computed(() => (usage.value?.quota && usage.value.quota > 0 ? usage.value.quota : null))
const usageRatio = computed(() =>
  usage.value && quota.value ? Math.min(1, usage.value.total / quota.value) : 0,
)

// --- export ------------------------------------------------------------------------------------
const exportAction = useAction()

async function download(): Promise<void> {
  await exportAction.run(async () => {
    // body 讀完前都在追蹤中：身分改變時整個下載會被中止，不會把別人的匯出存成檔案。
    const { blob, contentDisposition } = await exportAccount()
    const name = filenameFromDisposition(contentDisposition, 'shinsou-export.json')
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    document.body.append(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 2000)
  })
}

// --- delete ------------------------------------------------------------------------------------
const deleteOpen = ref(false)
const deletePassword = ref('')
const deleteAction = useAction()

function openDelete(): void {
  deletePassword.value = ''
  deleteAction.reset()
  deleteOpen.value = true
}

async function confirmDelete(): Promise<void> {
  const ok = await deleteAction.run(async () => {
    await withReauth(() => deleteAccount(deletePassword.value))
    return true
  })
  if (ok) {
    deleteOpen.value = false
    clearSession()
    await router.replace({ name: 'login' })
  }
}
</script>

<template>
  <div v-if="user">
    <div class="page-head"><h1>{{ $t('account.title') }}</h1></div>

    <section class="card" aria-labelledby="profile-title">
      <h2 id="profile-title">{{ $t('account.profile') }}</h2>
      <dl class="facts">
        <dt>{{ $t('field.username') }}</dt>
        <dd>{{ user.username }}</dd>
        <template v-if="user.handle">
          <dt>{{ $t('account.handle') }}</dt>
          <dd class="mono">{{ user.handle }}</dd>
        </template>
        <dt>{{ $t('account.role') }}</dt>
        <dd>{{ $t(`role.${user.role}`) }}</dd>
        <dt>{{ $t('account.createdAt') }}</dt>
        <dd>{{ formatDate(user.createdAt) }}</dd>
      </dl>
    </section>

    <section class="card" aria-labelledby="email-title">
      <h2 id="email-title">{{ $t('account.email') }}</h2>
      <p v-if="user.email" class="row">
        <span>{{ user.email }}</span>
        <span class="badge" :class="user.emailVerified ? 'badge-ok' : 'badge-warn'">
          {{ user.emailVerified ? $t('account.verified') : $t('account.unverified') }}
        </span>
      </p>
      <p v-else class="muted">{{ $t('account.emailNone') }}</p>

      <div v-if="user.email && !user.emailVerified" class="stack" style="margin-bottom: 1rem">
        <button type="button" class="btn btn-small" :disabled="resend.busy.value" @click="resend.resend">
          {{ $t('account.resend') }}
        </button>
        <ErrorNote :message="resend.message.value" :kind="resend.failed.value ? 'error' : 'success'" />
      </div>

      <form @submit.prevent="saveEmail(newEmail.trim())">
        <h3>{{ $t('account.changeEmail') }}</h3>
        <FormField :label="$t('account.newEmail')" :hint="$t('account.emailHint')">
          <template #default="{ id, describedby }">
            <input :id="id" v-model="newEmail" type="email" autocomplete="email" required :aria-describedby="describedby" />
          </template>
        </FormField>
        <FormField v-if="hasPassword" :label="$t('field.currentPassword')">
          <template #default="{ id }">
            <input :id="id" v-model="emailPassword" type="password" autocomplete="current-password" required />
          </template>
        </FormField>
        <ErrorNote :message="emailAction.error.value" />
        <ErrorNote :message="emailDone" kind="success" />
        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="emailAction.busy.value">{{ $t('common.save') }}</button>
          <button
            v-if="canRemoveEmail"
            type="button"
            class="btn"
            :disabled="emailAction.busy.value || (hasPassword && !emailPassword)"
            @click="saveEmail(null)"
          >
            {{ $t('account.removeEmail') }}
          </button>
        </div>
      </form>
    </section>

    <section class="card" aria-labelledby="password-title">
      <h2 id="password-title">{{ $t('account.password') }}</h2>
      <p v-if="!hasPassword" class="muted">{{ $t('account.passwordNone') }}</p>
      <form @submit.prevent="savePassword">
        <FormField v-if="hasPassword" :label="$t('field.currentPassword')">
          <template #default="{ id }">
            <input :id="id" v-model="curPassword" type="password" autocomplete="current-password" required />
          </template>
        </FormField>
        <FormField :label="$t('field.newPassword')" :hint="$t('account.passwordHint')">
          <template #default="{ id, describedby }">
            <input :id="id" v-model="nextPassword" type="password" autocomplete="new-password" minlength="8" maxlength="256" required :aria-describedby="describedby" />
          </template>
        </FormField>
        <FormField :label="$t('field.confirmPassword')">
          <template #default="{ id }">
            <input :id="id" v-model="nextConfirm" type="password" autocomplete="new-password" required />
          </template>
        </FormField>
        <ErrorNote :message="pwLocalError ?? pwAction.error.value" />
        <ErrorNote :message="pwDone" kind="success" />
        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="pwAction.busy.value">{{ hasPassword ? $t('common.save') : $t('account.passwordSetButton') }}</button>
          <button v-if="canRemovePassword" type="button" class="btn" :disabled="pwAction.busy.value" @click="removePwOpen = true">
            {{ $t('account.passwordRemoveButton') }}
          </button>
        </div>
      </form>
    </section>

    <PasskeySection @changed="e2eeRefresh++" />
    <E2eeSection :refresh-key="e2eeRefresh" />

    <section class="card" aria-labelledby="usage-title">
      <h2 id="usage-title">{{ $t('account.usage') }}</h2>
      <ErrorNote :message="usageError" />
      <template v-if="usage">
        <p>
          <strong v-if="quota">{{ $t('account.usageQuota', { total: formatNumber(usage.total), quota: formatNumber(quota) }) }}</strong>
          <strong v-else>{{ $t('account.usageRecords', { total: formatNumber(usage.total) }) }}</strong>
          <span v-if="quota" class="muted"> ({{ formatPercent(usageRatio) }})</span>
        </p>
        <div
          v-if="quota"
          class="progress progress-lg"
          role="progressbar"
          :aria-label="$t('account.usage')"
          aria-valuemin="0"
          aria-valuemax="100"
          :aria-valuenow="Math.round(usageRatio * 100)"
        >
          <span :style="{ width: `${usageRatio * 100}%` }"></span>
        </div>
        <p v-else class="muted">{{ $t('account.usageUnlimited') }}</p>
        <h3 style="margin-top: 1.25rem">{{ $t('account.byKind') }}</h3>
        <ul class="kind-list">
          <li v-for="k in KINDS" :key="k">
            {{ $t(`recordKind.${k}`) }}: <strong>{{ formatNumber(usage.byKind[k] ?? 0) }}</strong>
          </li>
        </ul>
        <p class="hint" style="margin-top: 0.75rem">{{ $t('account.usageNote') }}</p>
      </template>
    </section>

    <section class="card" aria-labelledby="export-title">
      <h2 id="export-title">{{ $t('account.export') }}</h2>
      <p class="muted">{{ $t('account.exportBody') }}</p>
      <ErrorNote :message="exportAction.error.value" />
      <button type="button" class="btn" :disabled="exportAction.busy.value" @click="download">
        {{ exportAction.busy.value ? $t('account.exporting') : $t('account.exportButton') }}
      </button>
    </section>

    <section class="card card-danger" aria-labelledby="danger-title">
      <h2 id="danger-title">{{ $t('account.danger') }}</h2>
      <h3>{{ $t('account.delete') }}</h3>
      <p class="muted">{{ $t('account.deleteBody') }}</p>
      <button type="button" class="btn btn-danger" @click="openDelete">{{ $t('account.deleteButton') }}</button>
    </section>

    <ConfirmDialog
      :open="removePwOpen"
      :title="$t('account.passwordRemoveTitle')"
      :message="$t('account.passwordRemoveBody')"
      :confirm-label="$t('account.passwordRemoveButton')"
      danger
      :busy="removePwAction.busy.value"
      :error="removePwAction.error.value"
      @confirm="confirmRemovePassword"
      @cancel="removePwOpen = false"
    />

    <ConfirmDialog
      :open="deleteOpen"
      :title="$t('account.deleteTitle')"
      :message="$t('account.deleteBody')"
      :confirm-label="$t('account.deleteButton')"
      danger
      :busy="deleteAction.busy.value"
      :error="deleteAction.error.value"
      :expect-text="user.username"
      :expect-label="$t('account.deleteType', { username: user.username })"
      :can-confirm="!hasPassword || deletePassword.length > 0"
      @confirm="confirmDelete"
      @cancel="deleteOpen = false"
    >
      <FormField v-if="hasPassword" :label="$t('field.password')">
        <template #default="{ id }">
          <input :id="id" v-model="deletePassword" type="password" autocomplete="current-password" />
        </template>
      </FormField>
    </ConfirmDialog>
  </div>
</template>
