import { ref } from 'vue'
import { ApiError } from '@/api/client'

/** The pending confirmation the global dialog (ReauthDialog) shows, if any. */
export const reauthPending = ref<{ resolve: () => void; reject: (e: unknown) => void; cause: ApiError } | null>(null)

/** Asks the user to confirm with a password or passkey. Rejects with `cause` when they cancel. */
export function requestReauth(cause: ApiError): Promise<void> {
  if (reauthPending.value) return Promise.reject(cause)
  return new Promise<void>((resolve, reject) => {
    reauthPending.value = { resolve, reject, cause }
  })
}

/**
 * Runs `fn`; when the server answers 403 `reauth_required` it asks the user to confirm (password or
 * passkey) and runs `fn` once more. A cancelled dialog rethrows the original error.
 */
export async function withReauth<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn()
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== 'reauth_required') throw e
    await requestReauth(e)
    return fn()
  }
}
