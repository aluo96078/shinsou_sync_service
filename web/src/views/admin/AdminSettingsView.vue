<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { ApiError } from '@/api/client'
import { adminGetSettings, adminUpdateSettings } from '@/api/endpoints'
import type {
  AdminSettings,
  EmailVerification,
  InstanceSettings,
  InstanceSettingsPatch,
  Registration,
} from '@/api/types'
import AdminLayout from '@/components/AdminLayout.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import SettingRow from '@/components/SettingRow.vue'
import { errorMessage, formatNumber, t } from '@/i18n'
import { useAction } from '@/lib/useAction'
import { loadInstance } from '@/stores/instance'

const REGISTRATIONS: readonly Registration[] = ['open', 'invite', 'closed']
const VERIFICATIONS: readonly EmailVerification[] = ['disabled', 'optional', 'required']
const SWITCH: readonly InstanceSettings['sharing'][] = ['enabled', 'disabled']
const E2EE_MODES: readonly InstanceSettings['e2ee'][] = ['disabled', 'optional', 'required']
const BLINDING: readonly InstanceSettings['e2eeBlinding'][] = ['user', 'required', 'disabled']
const SOCIAL: readonly InstanceSettings['e2eeSocial'][] = ['disclose', 'disabled']

const settings = ref<AdminSettings | null>(null)
const loadError = ref<string | null>(null)
const saved = ref<string | null>(null)
const saveAction = useAction()
const resetAction = useAction()

const form = reactive({
  name: '',
  description: '',
  registration: 'open' as Registration,
  emailVerification: 'disabled' as EmailVerification,
  termsUrl: '',
  privacyUrl: '',
  contact: '',
  sharing: 'enabled' as InstanceSettings['sharing'],
  reviews: 'enabled' as InstanceSettings['reviews'],
  visitorBrowsing: 'disabled' as InstanceSettings['visitorBrowsing'],
  passkeys: 'enabled' as InstanceSettings['passkeys'],
  passwordless: 'enabled' as InstanceSettings['passwordless'],
  e2ee: 'optional' as InstanceSettings['e2ee'],
  e2eeBlinding: 'user' as InstanceSettings['e2eeBlinding'],
  e2eeSocial: 'disclose' as InstanceSettings['e2eeSocial'],
})

function fillForm(v: InstanceSettings): void {
  form.name = v.name
  form.description = v.description
  form.registration = v.registration
  form.emailVerification = v.emailVerification
  form.termsUrl = v.termsUrl ?? ''
  form.privacyUrl = v.privacyUrl ?? ''
  form.contact = v.contact ?? ''
  form.sharing = v.sharing
  form.reviews = v.reviews
  form.visitorBrowsing = v.visitorBrowsing
  form.passkeys = v.passkeys
  form.passwordless = v.passwordless
  form.e2ee = v.e2ee
  form.e2eeBlinding = v.e2eeBlinding
  form.e2eeSocial = v.e2eeSocial
}

function apply(s: AdminSettings): void {
  settings.value = s
  fillForm(s.values)
}

onMounted(async () => {
  try {
    apply(await adminGetSettings())
  } catch (e) {
    loadError.value = errorMessage(e)
  }
})

function isOverridden(key: keyof InstanceSettings): boolean {
  return settings.value?.overridden.includes(key) ?? false
}

function defaultText(key: keyof InstanceSettings): string {
  const d = settings.value?.defaults
  if (!d) return ''
  switch (key) {
    case 'registration':
      return t(`registration.${d.registration}`)
    case 'emailVerification':
      return t(`emailVerification.${d.emailVerification}`)
    case 'sharing':
      return t(`sharing.${d.sharing}`)
    case 'reviews':
      return t(`sharing.${d.reviews}`)
    case 'visitorBrowsing':
      return t(`sharing.${d.visitorBrowsing}`)
    case 'passkeys':
      return t(`sharing.${d.passkeys}`)
    case 'passwordless':
      return t(`sharing.${d.passwordless}`)
    case 'e2ee':
      return t(`admin.e2eeMode.${d.e2ee}`)
    case 'e2eeBlinding':
      return t(`admin.e2eeBlinding.${d.e2eeBlinding}`)
    case 'e2eeSocial':
      return t(`admin.e2eeSocial.${d.e2eeSocial}`)
    default:
      return d[key] ? String(d[key]) : t('admin.settings.empty')
  }
}

async function afterChange(s: AdminSettings): Promise<void> {
  apply(s)
  saved.value = t('admin.settings.saved')
  await loadInstance(true)
}

async function save(): Promise<void> {
  saved.value = null
  const v = settings.value?.values
  if (!v) return
  const patch: InstanceSettingsPatch = {}
  if (form.name !== v.name) patch.name = form.name
  if (form.description !== v.description) patch.description = form.description
  if (form.registration !== v.registration) patch.registration = form.registration
  if (form.emailVerification !== v.emailVerification) patch.emailVerification = form.emailVerification
  if (form.termsUrl !== (v.termsUrl ?? '')) patch.termsUrl = form.termsUrl
  if (form.privacyUrl !== (v.privacyUrl ?? '')) patch.privacyUrl = form.privacyUrl
  if (form.contact !== (v.contact ?? '')) patch.contact = form.contact
  if (form.sharing !== v.sharing) patch.sharing = form.sharing
  if (form.reviews !== v.reviews) patch.reviews = form.reviews
  if (form.visitorBrowsing !== v.visitorBrowsing) patch.visitorBrowsing = form.visitorBrowsing
  if (form.passkeys !== v.passkeys) patch.passkeys = form.passkeys
  if (form.passwordless !== v.passwordless) patch.passwordless = form.passwordless
  if (form.e2ee !== v.e2ee) patch.e2ee = form.e2ee
  if (form.e2eeBlinding !== v.e2eeBlinding) patch.e2eeBlinding = form.e2eeBlinding
  if (form.e2eeSocial !== v.e2eeSocial) patch.e2eeSocial = form.e2eeSocial
  if (Object.keys(patch).length === 0) {
    saved.value = t('admin.settings.noChanges')
    return
  }
  await submitPatch(patch)
}

// Two changes need the administrator to confirm what they do: requiring encryption stops sync for
// accounts that have not set it up, and turning passkeys off locks out accounts without a password.
// The server answers 409 first (with the number of accounts), the dialog asks, and the same patch
// is sent again with `confirm` / `force`.
const guard = ref<{ kind: 'e2ee' | 'passkeys'; count: number; patch: InstanceSettingsPatch } | null>(null)
const guardAction = useAction()
const guardAck = ref(false)

async function submitPatch(patch: InstanceSettingsPatch): Promise<void> {
  const res = await saveAction.run(async () => {
    try {
      return await adminUpdateSettings(patch)
    } catch (e) {
      if (e instanceof ApiError && e.code === 'confirmation_required') {
        guard.value = { kind: 'e2ee', count: Number(e.details.affectedUsers ?? 0), patch }
        guardAck.value = false
        guardAction.reset()
        return null
      }
      if (e instanceof ApiError && e.code === 'passkey_only_users_exist') {
        guard.value = { kind: 'passkeys', count: Number(e.details.count ?? 0), patch }
        guardAck.value = false
        guardAction.reset()
        return null
      }
      throw e
    }
  })
  if (res) await afterChange(res)
}

async function confirmGuard(): Promise<void> {
  const g = guard.value
  if (!g) return
  const patch: InstanceSettingsPatch = { ...g.patch, ...(g.kind === 'e2ee' ? { confirm: true } : { force: true }) }
  const res = await guardAction.run(() => adminUpdateSettings(patch))
  if (res) {
    guard.value = null
    await afterChange(res)
  }
}

function cancelGuard(): void {
  guard.value = null
  // The form keeps the unsaved choice; put the saved values back so nothing is changed by accident.
  if (settings.value) fillForm(settings.value.values)
}

async function reset(key: keyof InstanceSettings): Promise<void> {
  saved.value = null
  saveAction.reset()
  const patch: InstanceSettingsPatch = { [key]: null }
  const res = await resetAction.run(() => adminUpdateSettings(patch))
  if (res) await afterChange(res)
}
</script>

<template>
  <AdminLayout :title="$t('admin.nav.settings')">
    <ErrorNote :message="loadError" />
    <p v-if="!settings && !loadError" class="muted" role="status">{{ $t('app.loading') }}</p>

    <form v-if="settings" class="card" @submit.prevent="save">
      <p class="muted">{{ $t('admin.settings.intro') }}</p>

      <SettingRow :label="$t('admin.settings.name')" :overridden="isOverridden('name')" :default-text="defaultText('name')" :busy="resetAction.busy.value" @reset="reset('name')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="form.name" type="text" minlength="1" maxlength="80" required :aria-describedby="describedby" />
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.description')" :overridden="isOverridden('description')" :default-text="defaultText('description')" :busy="resetAction.busy.value" @reset="reset('description')">
        <template #default="{ id, describedby }">
          <textarea :id="id" v-model="form.description" maxlength="500" :aria-describedby="describedby"></textarea>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.registration')" :overridden="isOverridden('registration')" :default-text="defaultText('registration')" :busy="resetAction.busy.value" @reset="reset('registration')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.registration" :aria-describedby="describedby">
            <option v-for="r in REGISTRATIONS" :key="r" :value="r">{{ $t(`registration.${r}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow
        :label="$t('admin.settings.emailVerification')"
        :overridden="isOverridden('emailVerification')"
        :default-text="defaultText('emailVerification')"
        :hint="settings.emailAvailable ? undefined : $t('admin.settings.emailUnavailable')"
        :busy="resetAction.busy.value"
        @reset="reset('emailVerification')"
      >
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.emailVerification" :aria-describedby="describedby">
            <option
              v-for="p in VERIFICATIONS"
              :key="p"
              :value="p"
              :disabled="p === 'required' && !settings.emailAvailable && settings.values.emailVerification !== 'required'"
            >
              {{ $t(`emailVerification.${p}`) }}
            </option>
          </select>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.termsUrl')" :overridden="isOverridden('termsUrl')" :default-text="defaultText('termsUrl')" :hint="$t('admin.settings.urlHint')" :busy="resetAction.busy.value" @reset="reset('termsUrl')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="form.termsUrl" type="url" maxlength="2048" :aria-describedby="describedby" />
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.privacyUrl')" :overridden="isOverridden('privacyUrl')" :default-text="defaultText('privacyUrl')" :hint="$t('admin.settings.urlHint')" :busy="resetAction.busy.value" @reset="reset('privacyUrl')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="form.privacyUrl" type="url" maxlength="2048" :aria-describedby="describedby" />
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.contact')" :overridden="isOverridden('contact')" :default-text="defaultText('contact')" :busy="resetAction.busy.value" @reset="reset('contact')">
        <template #default="{ id, describedby }">
          <input :id="id" v-model="form.contact" type="text" maxlength="200" :aria-describedby="describedby" />
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.sharing')" :overridden="isOverridden('sharing')" :default-text="defaultText('sharing')" :hint="$t('admin.settings.sharingHint')" :busy="resetAction.busy.value" @reset="reset('sharing')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.sharing" :aria-describedby="describedby">
            <option v-for="s in SWITCH" :key="s" :value="s">{{ $t(`sharing.${s}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.reviews')" :overridden="isOverridden('reviews')" :default-text="defaultText('reviews')" :hint="$t('admin.settings.reviewsHint')" :busy="resetAction.busy.value" @reset="reset('reviews')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.reviews" :aria-describedby="describedby">
            <option v-for="s in SWITCH" :key="s" :value="s">{{ $t(`sharing.${s}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow
        :label="$t('admin.settings.visitorBrowsing')"
        :overridden="isOverridden('visitorBrowsing')"
        :default-text="defaultText('visitorBrowsing')"
        :hint="form.reviews === 'disabled' ? $t('admin.settings.visitorNeedsReviews') : $t('admin.settings.visitorBrowsingHint')"
        :busy="resetAction.busy.value"
        @reset="reset('visitorBrowsing')"
      >
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.visitorBrowsing" :disabled="form.reviews === 'disabled'" :aria-describedby="describedby">
            <option v-for="s in SWITCH" :key="s" :value="s">{{ $t(`sharing.${s}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <h3 style="margin-top: 1.5rem">{{ $t('admin.settings.accessTitle') }}</h3>

      <SettingRow :label="$t('admin.settings.passkeys')" :overridden="isOverridden('passkeys')" :default-text="defaultText('passkeys')" :hint="$t('admin.settings.passkeysHint')" :busy="resetAction.busy.value" @reset="reset('passkeys')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.passkeys" :aria-describedby="describedby">
            <option v-for="s in SWITCH" :key="s" :value="s">{{ $t(`sharing.${s}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.passwordless')" :overridden="isOverridden('passwordless')" :default-text="defaultText('passwordless')" :hint="$t('admin.settings.passwordlessHint')" :busy="resetAction.busy.value" @reset="reset('passwordless')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.passwordless" :aria-describedby="describedby">
            <option v-for="s in SWITCH" :key="s" :value="s">{{ $t(`sharing.${s}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <h3 style="margin-top: 1.5rem">{{ $t('admin.settings.e2eeTitle') }}</h3>

      <SettingRow :label="$t('admin.settings.e2ee')" :overridden="isOverridden('e2ee')" :default-text="defaultText('e2ee')" :hint="$t('admin.settings.e2eeHint')" :busy="resetAction.busy.value" @reset="reset('e2ee')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.e2ee" :aria-describedby="describedby">
            <option v-for="m in E2EE_MODES" :key="m" :value="m">{{ $t(`admin.e2eeMode.${m}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.e2eeBlinding')" :overridden="isOverridden('e2eeBlinding')" :default-text="defaultText('e2eeBlinding')" :hint="$t('admin.settings.e2eeBlindingHint')" :busy="resetAction.busy.value" @reset="reset('e2eeBlinding')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.e2eeBlinding" :aria-describedby="describedby">
            <option v-for="m in BLINDING" :key="m" :value="m">{{ $t(`admin.e2eeBlinding.${m}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <SettingRow :label="$t('admin.settings.e2eeSocial')" :overridden="isOverridden('e2eeSocial')" :default-text="defaultText('e2eeSocial')" :hint="$t('admin.settings.e2eeSocialHint')" :busy="resetAction.busy.value" @reset="reset('e2eeSocial')">
        <template #default="{ id, describedby }">
          <select :id="id" v-model="form.e2eeSocial" :aria-describedby="describedby">
            <option v-for="m in SOCIAL" :key="m" :value="m">{{ $t(`admin.e2eeSocial.${m}`) }}</option>
          </select>
        </template>
      </SettingRow>

      <ErrorNote :message="saveAction.error.value ?? resetAction.error.value" />
      <ErrorNote :message="saved" kind="success" />
      <div class="form-actions">
        <button type="submit" class="btn btn-primary" :disabled="saveAction.busy.value">
          {{ saveAction.busy.value ? $t('common.saving') : $t('common.save') }}
        </button>
      </div>
    </form>

    <ConfirmDialog
      :open="guard !== null"
      :title="guard?.kind === 'e2ee' ? $t('admin.guard.e2eeTitle') : $t('admin.guard.passkeysTitle')"
      :message="guard?.kind === 'e2ee' ? $t('admin.guard.e2eeBody', { n: formatNumber(guard?.count ?? 0) }) : $t('admin.guard.passkeysBody', { n: formatNumber(guard?.count ?? 0) })"
      :confirm-label="guard?.kind === 'e2ee' ? $t('admin.guard.e2eeConfirm') : $t('admin.guard.passkeysConfirm')"
      danger
      :busy="guardAction.busy.value"
      :error="guardAction.error.value"
      :can-confirm="guardAck"
      @confirm="confirmGuard"
      @cancel="cancelGuard"
    >
      <label class="check">
        <input v-model="guardAck" type="checkbox" />
        <span>{{ guard?.kind === 'e2ee' ? $t('admin.guard.e2eeAck') : $t('admin.guard.passkeysAck') }}</span>
      </label>
    </ConfirmDialog>
  </AdminLayout>
</template>
