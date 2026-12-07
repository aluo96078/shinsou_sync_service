<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { adminAcceptRpId, adminOverview } from '@/api/endpoints'
import type { AdminOverview } from '@/api/types'
import AdminLayout from '@/components/AdminLayout.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import { errorMessage, formatNumber } from '@/i18n'
import { useAction } from '@/lib/useAction'

const data = ref<AdminOverview | null>(null)
const error = ref<string | null>(null)

async function load(): Promise<void> {
  try {
    data.value = await adminOverview()
  } catch (e) {
    error.value = errorMessage(e)
  }
}
onMounted(load)

const confirming = ref(false)
const accept = useAction()
async function confirmAccept(): Promise<void> {
  const ok = await accept.run(async () => {
    await adminAcceptRpId()
    return true
  })
  if (ok) {
    confirming.value = false
    await load()
  }
}
</script>

<template>
  <AdminLayout :title="$t('admin.title')">
    <ErrorNote :message="error" />
    <p v-if="!data && !error" class="muted" role="status">{{ $t('app.loading') }}</p>
    <template v-if="data">
      <section v-if="data.passkeys?.rpIdChanged" class="banner" role="alert" aria-labelledby="rp-title">
        <div class="banner-inner">
          <div>
            <p id="rp-title"><strong>{{ $t('admin.rpid.title') }}</strong></p>
            <p>{{ $t('admin.rpid.body') }}</p>
            <p>
              {{ $t('admin.rpid.old') }}: <span class="mono">{{ data.passkeys?.storedRpId || '-' }}</span>
              · {{ $t('admin.rpid.new') }}: <span class="mono">{{ data.passkeys?.rpId }}</span>
            </p>
            <p v-if="(data.passkeys?.passkeyOnlyUsers ?? 0) > 0">{{ $t('admin.rpid.passkeyOnly', { n: formatNumber(data.passkeys?.passkeyOnlyUsers ?? 0) }) }}</p>
          </div>
          <button type="button" class="btn btn-primary" @click="accept.reset(); confirming = true">{{ $t('admin.rpid.accept') }}</button>
        </div>
      </section>
      <ul class="stats">
        <li class="stat"><div class="stat-value">{{ formatNumber(data.users.total) }}</div><div class="stat-label">{{ $t('admin.overview.users') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.users.active) }}</div><div class="stat-label">{{ $t('admin.overview.active') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.users.suspended) }}</div><div class="stat-label">{{ $t('admin.overview.suspended') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.users.admins) }}</div><div class="stat-label">{{ $t('admin.overview.admins') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.devices) }}</div><div class="stat-label">{{ $t('admin.overview.devices') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.records) }}</div><div class="stat-label">{{ $t('admin.overview.records') }}</div></li>
        <li class="stat"><div class="stat-value">{{ formatNumber(data.works) }}</div><div class="stat-label">{{ $t('admin.overview.works') }}</div></li>
      </ul>
      <dl class="facts">
        <dt>{{ $t('admin.overview.version') }}</dt>
        <dd class="mono">{{ data.version }}</dd>
        <dt>{{ $t('admin.overview.email') }}</dt>
        <dd>
          <span class="badge" :class="data.emailAvailable ? 'badge-ok' : 'badge-warn'">
            {{ data.emailAvailable ? $t('admin.overview.emailOn') : $t('admin.overview.emailOff') }}
          </span>
        </dd>
      </dl>
    </template>
    <ConfirmDialog
      :open="confirming"
      :title="$t('admin.rpid.confirmTitle')"
      :message="$t('admin.rpid.confirmBody')"
      :confirm-label="$t('admin.rpid.accept')"
      :busy="accept.busy.value"
      :error="accept.error.value"
      @confirm="confirmAccept"
      @cancel="confirming = false"
    />
  </AdminLayout>
</template>
