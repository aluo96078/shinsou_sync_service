<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError } from '@/api/client'
import type { LibraryQuery } from '@/api/endpoints'
import type { Category, LibraryItem } from '@/api/types'
import CoverImage from '@/components/CoverImage.vue'
import EncryptedGate from '@/components/EncryptedGate.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import UnverifiedNotice from '@/components/UnverifiedNotice.vue'
import { errorMessage, formatNumber, formatPercent, t } from '@/i18n'
import { useLibraryFilters } from '@/lib/libraryFilters'
import { accountLocked, accountUnlocked, encrypted, lockVault, searchContext, syncSnapshot } from '@/stores/e2ee'
import { listCategories, listLibrary } from '@/stores/librarySource'

const PAGE_SIZE = 48
type Sort = NonNullable<LibraryQuery['sort']>
const SORTS: readonly Sort[] = ['recent', 'title', 'added']

const route = useRoute()
const router = useRouter()

function first(v: unknown): string {
  const x = Array.isArray(v) ? v[0] : v
  return typeof x === 'string' ? x : ''
}

// 加密帳號的搜尋字與分類只留在分頁記憶體，不寫進網址（見 lib/libraryFilters.ts）。
const { q, category, setQuery, scheduleQuery, cancelScheduled, scrubUrl, clear } = useLibraryFilters(
  route,
  router,
  () => encrypted.value,
  searchContext,
)
const sort = computed<Sort>(() => {
  const s = first(route.query.sort)
  return (SORTS as readonly string[]).includes(s) ? (s as Sort) : 'recent'
})
const showArchived = computed(() => first(route.query.archived) === 'include')
const filtersActive = computed(() => q.value !== '' || category.value !== '' || showArchived.value)

const searchText = ref(q.value)
const items = ref<LibraryItem[]>([])
const total = ref(0)
const loading = ref(true)
const loadingMore = ref(false)
const error = ref<string | null>(null)
const unverified = ref(false)
const categories = ref<Category[]>([])

let seq = 0

// debounce 與鎖定／換帳號／改模式的取消邏輯在 useLibraryFilters（scheduleQuery）。
watch(searchText, (v) => {
  scheduleQuery({ q: v.trim() })
})
// Keep the box in step with back/forward navigation.
watch(q, (v) => {
  if (v !== searchText.value.trim()) searchText.value = v
})
onBeforeUnmount(cancelScheduled)

function currentQuery(offset: number): LibraryQuery {
  const query: LibraryQuery = { sort: sort.value, offset, limit: PAGE_SIZE }
  if (q.value) query.q = q.value
  if (category.value) query.category = category.value
  if (showArchived.value) query.archived = 'include'
  return query
}

async function load(append: boolean): Promise<void> {
  const mine = ++seq
  if (append) loadingMore.value = true
  else loading.value = true
  error.value = null
  try {
    const page = await listLibrary(currentQuery(append ? items.value.length : 0))
    if (mine !== seq) return
    items.value = append ? [...items.value, ...page.items] : page.items
    total.value = page.total
    unverified.value = false
  } catch (e) {
    if (mine !== seq) return
    if (e instanceof ApiError && e.code === 'email_unverified') {
      unverified.value = true
      items.value = []
      total.value = 0
    } else if (e instanceof ApiError && e.code === 'e2ee_account' && accountLocked.value) {
      // The account became encrypted elsewhere; librarySource re-read /me/e2ee, so the unlock
      // screen is what to show, not an error.
      items.value = []
      total.value = 0
    } else {
      error.value = errorMessage(e)
    }
  } finally {
    if (mine === seq) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

async function loadCategories(): Promise<void> {
  try {
    categories.value = (await listCategories()).categories.filter((c) => c.key !== 'default')
  } catch {
    categories.value = []
  }
}

// An encrypted account is read from the decrypted snapshot (stores/librarySource.ts); it can only
// be shown while this tab holds the key.
async function start(): Promise<void> {
  if (accountLocked.value) {
    loading.value = false
    return
  }
  if (accountUnlocked.value) {
    try {
      await syncSnapshot()
    } catch (e) {
      error.value = errorMessage(e)
    }
  }
  void load(false)
  void loadCategories()
}

watch([q, category, sort, showArchived], () => {
  if (!accountLocked.value) void load(false)
})
watch(accountLocked, (locked) => {
  if (locked) {
    items.value = []
    total.value = 0
  } else {
    void start()
  }
})
onMounted(() => {
  scrubUrl()
  void start()
})

function clearFilters(): void {
  searchText.value = ''
  clear(sort.value === 'recent' ? {} : { sort: sort.value })
}

function ratio(item: LibraryItem): number | null {
  const p = item.progression
  return typeof p === 'number' && Number.isFinite(p) ? Math.min(1, Math.max(0, p)) : null
}
function author(item: LibraryItem): string {
  return item.author ?? ''
}
</script>

<template>
  <div>
    <div class="page-head">
      <h1>{{ $t('library.title') }}</h1>
      <span v-if="!accountLocked && !unverified && !loading && !error" class="muted" aria-live="polite">
        {{ $t('library.total', { total: formatNumber(total) }) }}
      </span>
      <button v-if="accountUnlocked" type="button" class="btn btn-small" @click="lockVault">{{ $t('e2ee.lock') }}</button>
    </div>

    <EncryptedGate v-if="accountLocked" />
    <UnverifiedNotice v-else-if="unverified" />

    <template v-else>
      <form class="filters" role="search" @submit.prevent>
        <div class="field">
          <label for="lib-q">{{ $t('library.search') }}</label>
          <input id="lib-q" v-model="searchText" type="search" autocomplete="off" maxlength="200" />
        </div>
        <div class="field">
          <label for="lib-cat">{{ $t('library.category') }}</label>
          <select id="lib-cat" :value="category" @change="setQuery({ category: ($event.target as HTMLSelectElement).value })">
            <option value="">{{ $t('library.categoryAll') }}</option>
            <option value="default">{{ $t('library.categoryDefault') }}</option>
            <option v-for="c in categories" :key="c.key" :value="c.key">{{ c.name || c.key }}</option>
          </select>
        </div>
        <div class="field">
          <label for="lib-sort">{{ $t('library.sort') }}</label>
          <select id="lib-sort" :value="sort" @change="setQuery({ sort: ($event.target as HTMLSelectElement).value === 'recent' ? undefined : ($event.target as HTMLSelectElement).value })">
            <option value="recent">{{ $t('library.sortRecent') }}</option>
            <option value="title">{{ $t('library.sortTitle') }}</option>
            <option value="added">{{ $t('library.sortAdded') }}</option>
          </select>
        </div>
        <label class="check">
          <input type="checkbox" :checked="showArchived" @change="setQuery({ archived: ($event.target as HTMLInputElement).checked ? 'include' : undefined })" />
          <span>{{ $t('library.showArchived') }}</span>
        </label>
      </form>

      <ErrorNote :message="error" />
      <p v-if="error" class="form-actions">
        <button type="button" class="btn" @click="load(false)">{{ $t('common.retry') }}</button>
      </p>

      <p v-if="loading" class="muted" role="status">{{ $t('app.loading') }}</p>

      <section v-else-if="!error && items.length === 0" class="empty-state">
        <template v-if="filtersActive">
          <h2>{{ $t('library.emptyFiltered') }}</h2>
          <button type="button" class="btn" @click="clearFilters">{{ $t('library.clearFilters') }}</button>
        </template>
        <template v-else>
          <h2>{{ $t('library.empty') }}</h2>
          <p>{{ $t('library.emptyBody') }}</p>
        </template>
      </section>

      <ul v-else-if="items.length > 0" class="book-grid">
        <li v-for="item in items" :key="item.key">
          <RouterLink class="book-card" :to="{ name: 'library-detail', params: { key: item.key } }">
            <div class="cover-wrap">
              <CoverImage :src="item.coverUrl" :title="item.title" />
              <span v-if="item.pinned || item.archived" class="badge-stack">
                <span v-if="item.pinned" class="badge badge-accent">{{ $t('library.pinned') }}</span>
                <span v-if="item.archived" class="badge">{{ $t('library.archived') }}</span>
              </span>
            </div>
            <p class="book-title">{{ item.title || $t('common.unknown') }}</p>
            <p v-if="author(item)" class="book-meta">{{ author(item) }}</p>
            <div
              v-if="ratio(item) !== null"
              class="progress"
              role="progressbar"
              :aria-label="$t('library.progress', { percent: formatPercent(ratio(item) ?? 0) })"
              aria-valuemin="0"
              aria-valuemax="100"
              :aria-valuenow="Math.round((ratio(item) ?? 0) * 100)"
            >
              <span :style="{ width: `${(ratio(item) ?? 0) * 100}%` }"></span>
            </div>
            <p v-if="item.trackedUnits > 0" class="book-meta">
              {{ t('library.chapters', { read: item.readUnits, tracked: item.trackedUnits }) }}
            </p>
          </RouterLink>
        </li>
      </ul>

      <div v-if="!loading && items.length < total" class="load-more">
        <button type="button" class="btn" :disabled="loadingMore" @click="load(true)">
          {{ loadingMore ? $t('app.loading') : $t('common.loadMore') }}
        </button>
      </div>
    </template>
  </div>
</template>
