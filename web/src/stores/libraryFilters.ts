// 加密帳號的書庫搜尋字與分類只留在分頁記憶體：不寫進 URL query、也不進 history state
// （網址會出現在瀏覽紀錄、書籤、Referer 與分享出去的連結，而書名與分類名稱是被加密保護的內容）。
import { reactive } from 'vue'

export const encryptedFilters = reactive({ q: '', category: '' })

/** 搜尋 debounce 的計時器：鎖定、換帳號、加密模式變更時要一併取消（見 createFilterDebounce）。 */
const pendingCancels = new Set<() => void>()

/** 取消所有還沒執行的搜尋 debounce 回呼。 */
export function cancelPendingFilterUpdates(): void {
  for (const cancel of [...pendingCancels]) cancel()
}

/**
 * 搜尋字的 debounce。排程當下記住 `context()`（userId、vault generation、加密模式），
 * 回呼執行前再比對一次，不同就丟棄：計時器期間若鎖定、換了帳號或模式改變，
 * 舊帳號輸入的字不能寫進新帳號的 filters，也不能因此發出請求。
 */
export function createFilterDebounce(context: () => string): {
  schedule: (fn: () => void, delayMs: number) => void
  cancel: () => void
} {
  let timer: ReturnType<typeof setTimeout> | null = null
  function cancel(): void {
    if (timer) clearTimeout(timer)
    timer = null
    pendingCancels.delete(cancel)
  }
  function schedule(fn: () => void, delayMs: number): void {
    cancel()
    const scheduledFor = context()
    pendingCancels.add(cancel)
    timer = setTimeout(() => {
      timer = null
      pendingCancels.delete(cancel)
      if (context() !== scheduledFor) return
      fn()
    }, delayMs)
  }
  return { schedule, cancel }
}

/** 鎖定、登出或換帳號時清空，避免上一個帳號的搜尋字留在記憶體；同時取消待執行的搜尋回呼。 */
export function clearEncryptedFilters(): void {
  cancelPendingFilterUpdates()
  encryptedFilters.q = ''
  encryptedFilters.category = ''
}
