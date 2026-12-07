import { beforeEach, describe, expect, it } from 'vitest'
import { effectScope } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { useLibraryFilters } from './libraryFilters'
import { clearEncryptedFilters } from '@/stores/libraryFilters'

async function setup(encrypted: boolean, initial = '/') {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: {} }] })
  await router.push(initial)
  await router.isReady()
  const scope = effectScope()
  const f = scope.run(() => useLibraryFilters(router.currentRoute.value, router, () => encrypted))!
  return { router, f }
}

beforeEach(() => clearEncryptedFilters())

describe('書庫搜尋與分類', () => {
  it('明文模式：q 與 category 寫在 URL', async () => {
    const { router, f } = await setup(false)
    f.setQuery({ q: 'naruto', category: 'c1', sort: 'title' })
    await router.isReady()
    await new Promise((r) => setTimeout(r, 0))
    expect(router.currentRoute.value.query).toEqual({ q: 'naruto', category: 'c1', sort: 'title' })
  })

  it('加密模式：q 與 category 只在記憶體，URL 與 history state 都沒有', async () => {
    const { router, f } = await setup(true)
    f.setQuery({ q: 'secret title', category: 'cat-x', sort: 'title' })
    await new Promise((r) => setTimeout(r, 0))
    expect(f.q.value).toBe('secret title')
    expect(f.category.value).toBe('cat-x')
    const route = router.currentRoute.value
    expect(route.query).toEqual({ sort: 'title' }) // 其餘參數仍在 URL
    expect(route.fullPath).not.toContain('secret')
    expect(JSON.stringify(window.history.state ?? null)).not.toContain('secret')
  })

  it('加密模式：網址上既有的 q／category 會被清掉', async () => {
    const { router, f } = await setup(true, '/?q=old&category=c&sort=title')
    f.scrubUrl()
    await new Promise((r) => setTimeout(r, 0))
    expect(router.currentRoute.value.query).toEqual({ sort: 'title' })
  })

  it('加密模式：clear 清掉記憶體中的篩選', async () => {
    const { f } = await setup(true)
    f.setQuery({ q: 'x' })
    f.clear()
    expect(f.q.value).toBe('')
  })
})
