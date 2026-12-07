import { afterEach, describe, expect, it, vi } from 'vitest'
import { createRouter, createWebHistory } from 'vue-router'

const DEVICE = 'eyJuYW1lIjoiUGl4ZWwifQ'
const ADDRESS = `/app-auth?client=shinsou-app&intent=login&state=s1&device=${DEVICE}`

afterEach(() => {
  window.history.replaceState(null, '', '/')
  vi.resetModules()
})

async function load(address: string) {
  window.history.replaceState(null, '', address)
  vi.resetModules()
  return import('./handoffCapture')
}

describe('the hand-off device parameter', () => {
  it('is taken out of the address before anything else sees it and kept in memory', async () => {
    const m = await load(ADDRESS)
    expect(window.location.search).not.toContain('device')
    expect(window.location.search).toContain('intent=login')
    expect(m.handoffDevice()).toBe(DEVICE)
  })

  it('matches the address the way the router does: case-insensitive, with or without a trailing slash', async () => {
    for (const path of ['/APP-AUTH', '/App-Auth/', '/app-auth/']) {
      const m = await load(`${path}?intent=login&device=${DEVICE}`)
      expect(window.location.search).not.toContain('device')
      expect(m.handoffDevice()).toBe(DEVICE)
      // the router resolves the same address to the same page
      const Stub = { template: '<div />' }
      const router = createRouter({ history: createWebHistory(), routes: [{ path: '/app-auth', name: 'app-auth', component: Stub }] })
      expect(router.resolve(path).name).toBe('app-auth')
    }
    const m = await load('/app-authx?device=abc')
    expect(window.location.search).toBe('?device=abc')
    expect(m.handoffDevice()).toBeNull()
  })

  it('matches the whole path, not its end', async () => {
    for (const path of ['/library/app-auth', '/x/APP-AUTH/', '/app-auth/extra']) {
      const m = await load(`${path}?device=abc`)
      expect(window.location.search).toBe('?device=abc')
      expect(m.handoffDevice()).toBeNull()
    }
  })

  it('applies the router\'s base: the page under a <base href> prefix is the page; outside it the raw path is used', async () => {
    const base = document.createElement('base')
    base.setAttribute('href', '/shinsou/')
    document.head.appendChild(base)
    try {
      const m = await load(`/shinsou/app-auth?device=${DEVICE}`)
      expect(window.location.search).not.toContain('device')
      expect(m.handoffDevice()).toBe(DEVICE)
      const u = await load(`/SHINSOU/App-Auth?device=${DEVICE}`) // the base prefix is matched case-insensitively
      expect(window.location.search).not.toContain('device')
      expect(u.handoffDevice()).toBe(DEVICE)
      // a path outside the base is left as it is, like vue-router's stripBase does, and then matched
      const n = await load(`/app-auth?device=${DEVICE}`)
      expect(window.location.search).not.toContain('device')
      expect(n.handoffDevice()).toBe(DEVICE)
      const o = await load('/other/app-auth?device=abc') // still not the page
      expect(o.handoffDevice()).toBeNull()
    } finally {
      base.remove()
    }
  })

  it('follows stripBase at the edges of the base: no path boundary, exactly like the router', async () => {
    const base = document.createElement('base')
    base.setAttribute('href', '/app/')
    document.head.appendChild(base)
    try {
      // "/app/app-auth" is the page under the base
      const a = await load(`/app/app-auth?device=${DEVICE}`)
      expect(a.handoffDevice()).toBe(DEVICE)
      // "/app-auth" with base "/app": the router strips "/app" and sees "-auth", which is not the page
      const b = await load('/app-auth?device=abc')
      expect(window.location.search).toBe('?device=abc')
      expect(b.handoffDevice()).toBeNull()
      // "/application/app-auth" starts with the base text too: "lication/app-auth", not the page
      const c = await load('/application/app-auth?device=abc')
      expect(c.handoffDevice()).toBeNull()
      // the base itself is "/"
      const d = await load('/app?device=abc')
      expect(d.handoffDevice()).toBeNull()
    } finally {
      base.remove()
    }
  })

  it('leaves other pages and addresses without the parameter alone', async () => {
    const m = await load('/library?device=abc')
    expect(window.location.search).toBe('?device=abc')
    expect(m.handoffDevice()).toBeNull()
  })

  it('the router never sees it: navigation, going back and the sign-in redirect', async () => {
    const m = await load(ADDRESS)
    const Stub = { template: '<div />' }
    const router = createRouter({
      history: createWebHistory(),
      routes: [
        { path: '/', component: Stub },
        { path: '/login', name: 'login', component: Stub },
        { path: '/app-auth', name: 'app-auth', component: Stub, meta: { auth: true } },
      ],
    })
    router.beforeEach((to) => (to.meta.auth && to.query.signedIn !== '1' ? { name: 'login', query: { redirect: to.fullPath } } : true))
    await router.push(window.location.pathname + window.location.search)
    await router.isReady()
    // the unauthenticated hand-off is redirected to the sign-in page: the redirect holds the address
    const login = router.currentRoute.value
    expect(login.name).toBe('login')
    expect(login.fullPath).not.toContain('device')
    expect(String(login.query.redirect)).not.toContain('device')
    expect(window.location.href).not.toContain('device')
    // after signing in the page is shown again from the redirect, and the device is still in memory
    await router.push(String(login.query.redirect) + '&signedIn=1')
    expect(router.currentRoute.value.name).toBe('app-auth')
    expect(router.currentRoute.value.fullPath).not.toContain('device')
    expect(m.handoffDevice()).toBe(DEVICE)
    // going back does not bring it back either
    window.history.back()
    await new Promise((r) => setTimeout(r, 20))
    expect(window.location.href).not.toContain('device')
    expect(m.handoffDevice()).toBe(DEVICE)
  })
})
