// 搜尋 debounce：排程後鎖定、換帳號、改加密模式，回呼都不得改動 filters 或發出請求。
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { effectScope, nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { session } from '@/api/session'
import { getSodium, setUnlocked } from '@/e2ee'
import { useLibraryFilters } from './libraryFilters'
import { encryptedFilters } from '@/stores/libraryFilters'
import { encrypted, lockVault, searchContext } from '@/stores/e2ee'

const user = (id: string, encryption: string) => ({ id, encryption, epoch: 1 }) as never

async function setup() {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: {} }] })
  await router.push('/')
  await router.isReady()
  const replace = vi.spyOn(router, 'replace')
  const f = effectScope().run(() => useLibraryFilters(router.currentRoute.value, router, () => encrypted.value, searchContext))!
  return { router, f, replace }
}

beforeEach(async () => {
  await getSodium()
  session.user = user('A', 'e2ee')
  setUnlocked('A', 1, new Uint8Array(32).fill(1))
  vi.useFakeTimers()
})
afterEach(() => {
  vi.useRealTimers()
  lockVault()
  session.user = null
})

describe('搜尋 debounce 的取消與丟棄', () => {
  it('沒有任何變動：debounce 後照常寫入', async () => {
    const { f } = await setup()
    f.scheduleQuery({ q: 'abc' })
    vi.advanceTimersByTime(300)
    expect(encryptedFilters.q).toBe('abc')
  })

  it('排程後鎖定 vault：回呼不改 filters、不發請求', async () => {
    const { f, replace } = await setup()
    f.scheduleQuery({ q: 'secret' })
    lockVault()
    vi.advanceTimersByTime(1000)
    expect(encryptedFilters.q).toBe('')
    expect(replace).not.toHaveBeenCalled()
  })

  it('排程後換帳號：回呼不改 filters、不發請求', async () => {
    const { f, replace } = await setup()
    f.scheduleQuery({ q: 'from-A' })
    session.user = user('B', 'e2ee')
    await nextTick()
    vi.advanceTimersByTime(1000)
    expect(encryptedFilters.q).toBe('')
    expect(replace).not.toHaveBeenCalled()
  })

  it('排程後改加密模式：回呼不改 filters、不發請求', async () => {
    const { f, replace } = await setup()
    f.scheduleQuery({ q: 'mode' })
    session.user = user('A', 'e2ee_blinded')
    await nextTick()
    vi.advanceTimersByTime(1000)
    expect(encryptedFilters.q).toBe('')
    expect(replace).not.toHaveBeenCalled()
  })

  it('context 在計時器中途變了（即使沒人取消）：回呼仍被丟棄', async () => {
    let ctx = 'a'
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: {} }] })
    await router.push('/')
    const replace = vi.spyOn(router, 'replace')
    const f = effectScope().run(() => useLibraryFilters(router.currentRoute.value, router, () => false, () => ctx))!
    f.scheduleQuery({ q: 'x' })
    ctx = 'b'
    vi.advanceTimersByTime(1000)
    expect(replace).not.toHaveBeenCalled()
  })
})
