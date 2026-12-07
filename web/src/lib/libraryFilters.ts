import { computed, type ComputedRef } from 'vue'
import type { LocationQueryRaw, RouteLocationNormalizedLoaded, Router } from 'vue-router'
import { clearEncryptedFilters, createFilterDebounce, encryptedFilters } from '@/stores/libraryFilters'

function first(v: unknown): string {
  const x = Array.isArray(v) ? v[0] : v
  return typeof x === 'string' ? x : ''
}

/**
 * 書庫的搜尋字與分類。明文帳號寫在 URL query；加密帳號（e2ee、e2ee_blinded）只放在分頁記憶體，
 * 且會把網址上既有的 q／category 清掉。其餘參數（sort、archived）一律維持在 URL。
 */
export function useLibraryFilters(
  route: RouteLocationNormalizedLoaded,
  router: Router,
  isEncrypted: () => boolean,
  /** 搜尋 debounce 的身分標記（userId、vault generation、加密模式）；排程後標記變了就丟棄回呼。 */
  context: () => string = () => '',
): {
  q: ComputedRef<string>
  category: ComputedRef<string>
  setQuery: (patch: Record<string, string | undefined>) => void
  scrubUrl: () => void
  /** debounce 後再寫入搜尋字；排程後鎖定、換帳號或改模式則取消，不會改動 filters。 */
  scheduleQuery: (patch: Record<string, string | undefined>, delayMs?: number) => void
  cancelScheduled: () => void
  clear: (keep?: Record<string, string>) => void
} {
  const q = computed(() => (isEncrypted() ? encryptedFilters.q : first(route.query.q)))
  const category = computed(() => (isEncrypted() ? encryptedFilters.category : first(route.query.category)))

  function setQuery(patch: Record<string, string | undefined>): void {
    const rest = { ...patch }
    if (isEncrypted()) {
      if ('q' in rest) encryptedFilters.q = rest.q ?? ''
      if ('category' in rest) encryptedFilters.category = rest.category ?? ''
      delete rest.q
      delete rest.category
    }
    const next: LocationQueryRaw = { ...route.query, ...rest }
    if (isEncrypted()) {
      delete next.q
      delete next.category
    }
    for (const k of Object.keys(next)) if (next[k] === undefined || next[k] === '') delete next[k]
    void router.replace({ query: next })
  }

  const debounce = createFilterDebounce(context)
  function scheduleQuery(patch: Record<string, string | undefined>, delayMs = 300): void {
    debounce.schedule(() => {
      if ('q' in patch && (patch.q ?? '') === q.value && Object.keys(patch).length === 1) return
      setQuery(patch)
    }, delayMs)
  }

  /** 把舊連結或明文模式留下的 q／category 從網址拿掉（只在加密模式）。 */
  function scrubUrl(): void {
    if (!isEncrypted() || (route.query.q === undefined && route.query.category === undefined)) return
    const next: LocationQueryRaw = { ...route.query }
    delete next.q
    delete next.category
    void router.replace({ query: next })
  }

  function clear(keep: Record<string, string> = {}): void {
    debounce.cancel()
    clearEncryptedFilters()
    void router.replace({ query: keep })
  }

  return { q, category, setQuery, scheduleQuery, cancelScheduled: debounce.cancel, scrubUrl, clear }
}
