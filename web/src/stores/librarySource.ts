// The library views read through these: the server's own endpoints for unencrypted accounts, the
// client-side views over the decrypted snapshot for encrypted ones (the server answers those with
// 409 e2ee_account).
import { getLibraryEntry as serverEntry, listCategories as serverCategories, listLibrary as serverList, type LibraryQuery } from '@/api/endpoints'
import { ApiError } from '@/api/client'
import type { Category, LibraryDetail, LibraryPage } from '@/api/types'
import { buildLibraryView, getLibraryEntry as localEntry, listCategories as localCategories } from '@/e2ee'
import { encrypted, loadE2ee, ownedSnapshot, syncSnapshot } from '@/stores/e2ee'

/**
 * A plaintext read that the server answers with 409 e2ee_account means the account was switched to
 * encryption elsewhere while this tab still believed it was plain. Re-read /me/e2ee (it updates
 * session.user.encryption, so the views switch to the locked screen) and pass the error on.
 */
async function plain<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read()
  } catch (e) {
    if (e instanceof ApiError && e.status === 409 && e.code === 'e2ee_account') {
      try {
        await loadE2ee()
      } catch {
        // the account changed again or signed out: the original error is what the caller needs
      }
    }
    throw e
  }
}

async function localSnapshot() {
  // Only a snapshot decrypted for the current user and key generation may be read; re-checked
  // after the sync, in case the account switched while it ran.
  if (!ownedSnapshot()) await syncSnapshot()
  const snap = ownedSnapshot()
  if (!snap) throw new ApiError(409, 'e2ee_account', 'unlock the account first')
  return snap
}

export async function listLibrary(query: LibraryQuery, signal?: AbortSignal): Promise<LibraryPage> {
  if (!encrypted.value) return plain(() => serverList(query, signal))
  return buildLibraryView(await localSnapshot(), query)
}

export async function getLibraryEntry(key: string): Promise<LibraryDetail> {
  if (!encrypted.value) return plain(() => serverEntry(key))
  const entry = localEntry(await localSnapshot(), key)
  if (!entry) throw new ApiError(404, 'not_found', 'not found')
  return entry
}

export async function listCategories(): Promise<{ categories: Category[] }> {
  if (!encrypted.value) return plain(() => serverCategories())
  return { categories: localCategories(await localSnapshot()) }
}
