// The browser hand-off for the app (docs/spec/passkey.md section 15) puts the device description in
// the address of /app-auth. This module runs before the router exists (main.ts imports it first): it
// takes the `device` parameter out of the address with history.replaceState, so the router's first
// location, every route and fullPath after it, the sign-in redirect and the browser history never
// contain it, and keeps the value in memory for the page. A reload loses it (the app opens the page
// again); that is the price of keeping it out of the address.
//
// No cross-tab coordination (lib/leaseLock) is needed here: the capture runs once, synchronously,
// when this tab's script loads, reads this tab's own address and writes only this tab's own history
// entry and memory. No state is shared between tabs, so there is nothing to exclude.

// Vue Router matches paths case-insensitively and with or without a trailing slash (its defaults:
// `sensitive: false`, `strict: false`, and router.ts sets neither), so the capture does the same.
const PAGE = /^\/app-auth\/?$/i

// The router (createWebHistory() without an argument) takes its base from the page's <base href>
// (path only, no trailing slash) and matches routes against the path after it. The capture does the
// same, and matches the whole remaining path, not its end: /library/app-auth is not the page.
function routerBase(doc: Document | undefined): string {
  let base = (doc?.querySelector('base')?.getAttribute('href') ?? '') || '/'
  base = base.replace(/^\w+:\/\/[^/]+/, '')
  if (base[0] !== '/' && base[0] !== '#') base = '/' + base
  return base.replace(/\/$/, '')
}

function routePath(pathname: string): string {
  const base = routerBase(typeof document !== 'undefined' ? document : undefined)
  if (!base) return pathname
  // vue-router's stripBase, exactly: the prefix is compared case-insensitively and WITHOUT a path
  // boundary, so with base "/app" the path "/app-auth" becomes "-auth" (not the page) and
  // "/app/app-auth" becomes "/app-auth". A path that does not start with the base is left as it is.
  if (!pathname.toLowerCase().startsWith(base.toLowerCase())) return pathname
  return pathname.slice(base.length) || '/'
}

let captured: string | null = null

/** Takes the `device` parameter of an /app-auth address out of the address bar and remembers it. */
export function captureHandoffDevice(loc: Location = window.location, hist: History = window.history): string | null {
  if (!PAGE.test(routePath(loc.pathname))) return captured
  const url = new URL(loc.href)
  const device = url.searchParams.get('device')
  if (device === null) return captured
  captured = device
  url.searchParams.delete('device')
  hist.replaceState(hist.state, '', url.pathname + url.search + url.hash)
  return captured
}

/** The captured device parameter (base64url JSON), or null. Kept in memory only. */
export function handoffDevice(): string | null {
  return captured
}

/** Forgets it (after the hand-off finished or the page is left). */
export function forgetHandoffDevice(): void {
  captured = null
}

captureHandoffDevice()
