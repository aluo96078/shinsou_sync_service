/**
 * Requests made while holding the cross-tab session lock end within this long (they are aborted
 * after it). The lock is released only after the request has really terminated, so the next tab
 * never sends a cookie-mutating request while an earlier one may still be in flight.
 */
export const LOCKED_REQUEST_TIMEOUT_MS = 20_000
