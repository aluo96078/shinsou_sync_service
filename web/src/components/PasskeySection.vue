<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { reloadMe } from '@/api/auth'
import { deletePasskey, listPasskeys, passkeyRegisterOptions, passkeyRegisterVerify, renamePasskey } from '@/api/endpoints'
import type { Passkey } from '@/api/types'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import FormField from '@/components/FormField.vue'
import { errorMessage, formatDateTime, t } from '@/i18n'
import { PasskeyError } from '@/lib/passkeyError'
import { useAction } from '@/lib/useAction'
import { createCredential, passkeysSupported } from '@/lib/webauthn'
import { passkeysFeature } from '@/stores/instance'
import { withReauth } from '@/stores/reauth'

const emit = defineEmits<{ changed: [] }>()

const passkeys = ref<Passkey[]>([])
const loading = ref(true)
const loadError = ref<string | null>(null)
const notice = ref<string | null>(null)
const supported = passkeysSupported()
const canAdd = computed(() => passkeysFeature.value && supported)

async function load(): Promise<void> {
  try {
    passkeys.value = (await listPasskeys()).passkeys
    loadError.value = null
  } catch (e) {
    loadError.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)

// --- add ----------------------------------------------------------------------------------------
const newName = ref('')
const addAction = useAction()

async function add(): Promise<void> {
  notice.value = null
  const added = await addAction.run(async () => {
    try {
      return await withReauth(async () => {
        const o = await passkeyRegisterOptions()
        const { credential } = await createCredential(o.publicKey)
        const name = newName.value.trim()
        return passkeyRegisterVerify({ ceremonyId: o.ceremonyId, credential, ...(name ? { name } : {}) })
      })
    } catch (e) {
      if (e instanceof PasskeyError && e.reason === 'cancelled') return null
      throw e
    }
  })
  if (added) {
    newName.value = ''
    notice.value = added.prfCapable ? t('passkeys.added') : t('passkeys.addedNoPrf')
    await Promise.all([load(), reloadMe()])
    emit('changed')
  }
}

// --- rename -------------------------------------------------------------------------------------
const renaming = ref<Passkey | null>(null)
const renameValue = ref('')
const renameAction = useAction()

function startRename(p: Passkey): void {
  renaming.value = p
  renameValue.value = p.name
  renameAction.reset()
}

async function confirmRename(): Promise<void> {
  const p = renaming.value
  if (!p) return
  const updated = await renameAction.run(() => renamePasskey(p.id, renameValue.value.trim()))
  if (updated) {
    passkeys.value = passkeys.value.map((x) => (x.id === updated.id ? updated : x))
    renaming.value = null
  }
}

// --- delete -------------------------------------------------------------------------------------
const removing = ref<Passkey | null>(null)
const removeAction = useAction()

function startRemove(p: Passkey): void {
  removing.value = p
  removeAction.reset()
}

async function confirmRemove(): Promise<void> {
  const p = removing.value
  if (!p) return
  const ok = await removeAction.run(async () => {
    await withReauth(() => deletePasskey(p.id))
    return true
  })
  if (ok) {
    removing.value = null
    notice.value = t('passkeys.removed')
    await Promise.all([load(), reloadMe()])
    emit('changed')
  }
}
</script>

<template>
  <section class="card" aria-labelledby="passkeys-title">
    <h2 id="passkeys-title">{{ $t('passkeys.title') }}</h2>
    <p class="muted">{{ $t('passkeys.intro') }}</p>
    <ErrorNote :message="loadError" />
    <p v-if="loading" class="muted" role="status">{{ $t('app.loading') }}</p>
    <p v-else-if="passkeys.length === 0 && !loadError" class="muted">{{ $t('passkeys.none') }}</p>

    <ul v-if="passkeys.length > 0" class="stack" style="list-style: none; padding: 0">
      <li v-for="p in passkeys" :key="p.id" class="row" style="justify-content: space-between; gap: 0.75rem; flex-wrap: wrap">
        <div>
          <strong>{{ p.name }}</strong>
          <span v-if="p.prfCapable" class="badge badge-ok" style="margin-left: 0.4rem">{{ $t('passkeys.prfCapable') }}</span>
          <span v-else class="badge" style="margin-left: 0.4rem">{{ $t('passkeys.noPrf') }}</span>
          <span v-if="p.backupState" class="badge" style="margin-left: 0.25rem">{{ $t('passkeys.synced') }}</span>
          <div class="hint">
            {{ $t('passkeys.created', { date: formatDateTime(p.createdAt) }) }}
            ·
            {{ p.lastUsedAt ? $t('passkeys.lastUsed', { date: formatDateTime(p.lastUsedAt) }) : $t('passkeys.neverUsed') }}
          </div>
        </div>
        <div class="cell-actions">
          <button type="button" class="btn btn-small" @click="startRename(p)">{{ $t('devices.rename') }}</button>
          <button type="button" class="btn btn-small btn-link-danger" @click="startRemove(p)">{{ $t('common.delete') }}</button>
        </div>
      </li>
    </ul>

    <ErrorNote :message="notice" kind="success" />
    <form v-if="canAdd" @submit.prevent="add">
      <h3>{{ $t('passkeys.add') }}</h3>
      <FormField :label="$t('passkeys.name')" :hint="$t('passkeys.nameHint')" optional>
        <template #default="{ id, describedby }">
          <input :id="id" v-model="newName" type="text" maxlength="64" autocomplete="off" :aria-describedby="describedby" />
        </template>
      </FormField>
      <ErrorNote :message="addAction.error.value" />
      <div class="form-actions">
        <button type="submit" class="btn btn-primary" :disabled="addAction.busy.value">{{ $t('passkeys.addButton') }}</button>
      </div>
      <p v-if="passkeys.length < 2" class="hint">{{ $t('passkeys.twoHint') }}</p>
    </form>
    <p v-else-if="!supported" class="hint">{{ $t('passkey.err.unsupported') }}</p>
    <p v-else class="hint">{{ $t('passkeys.disabled') }}</p>

    <ConfirmDialog
      :open="renaming !== null"
      :title="$t('passkeys.renameTitle')"
      :confirm-label="$t('common.save')"
      :busy="renameAction.busy.value"
      :error="renameAction.error.value"
      :can-confirm="renameValue.trim().length > 0"
      @confirm="confirmRename"
      @cancel="renaming = null"
    >
      <FormField :label="$t('passkeys.name')">
        <template #default="{ id }">
          <input :id="id" v-model="renameValue" type="text" maxlength="64" required />
        </template>
      </FormField>
    </ConfirmDialog>

    <ConfirmDialog
      :open="removing !== null"
      :title="$t('passkeys.removeTitle', { name: removing?.name ?? '' })"
      :message="$t('passkeys.removeBody')"
      :confirm-label="$t('common.delete')"
      danger
      :busy="removeAction.busy.value"
      :error="removeAction.error.value"
      @confirm="confirmRemove"
      @cancel="removing = null"
    />
  </section>
</template>
