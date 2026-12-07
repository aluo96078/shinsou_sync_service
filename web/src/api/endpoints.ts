import { blob, json, noContent } from './client'
import { readCsrfCookie } from '@/lib/cookies'
import { LOCKED_REQUEST_TIMEOUT_MS } from './timeouts'
import type {
  AdminOverview,
  AdminSettings,
  AdminUser,
  AdminUserPatch,
  AppAuthCompleteRequest,
  AppAuthCompleteResponse,
  AuditEntry,
  Category,
  Device,
  E2eeState,
  Instance,
  InstanceSettingsPatch,
  HelpfulVote,
  Invite,
  LibraryDetail,
  LibraryPage,
  ModReportPage,
  Paged,
  Passkey,
  PasskeyOptions,
  RecoveryLink,
  ReceiveFrom,
  Reply,
  ReplyPage,
  Report,
  ReportInput,
  ResolveAction,
  Review,
  ReviewInput,
  ReviewPage,
  Share,
  SharePage,
  ShareRequest,
  ShareStatus,
  SharingPreferences,
  Usage,
  User,
  UserList,
  UserPage,
  WebLoginRequest,
  WebRegisterRequest,
  WebSession,
  AcceptedShare,
  WorkPage,
} from './types'

const V1 = '/api/v1'

// --- instance / web session ------------------------------------------------------------------

export const getInstance = () =>
  json<Instance>('GET', '/.well-known/shinsou', { auth: false })

export const webLogin = (body: WebLoginRequest) =>
  json<WebSession>('POST', `${V1}/web/login`, { body, auth: false, timeoutMs: LOCKED_REQUEST_TIMEOUT_MS })

export const webRegister = (body: WebRegisterRequest) =>
  json<WebSession>('POST', `${V1}/web/register`, { body, auth: false, timeoutMs: LOCKED_REQUEST_TIMEOUT_MS })

export const webLogout = (sessionId: string) => {
  const csrf = readCsrfCookie()
  return noContent('POST', `${V1}/web/logout`, {
    auth: false,
    timeoutMs: LOCKED_REQUEST_TIMEOUT_MS,
    body: { sessionId },
    headers: csrf ? { 'X-CSRF-Token': csrf } : {},
  })
}

// --- account ---------------------------------------------------------------------------------

export const getMe = () => json<User>('GET', `${V1}/me`)

export const changePassword = (currentPassword: string, newPassword: string) =>
  noContent('POST', `${V1}/me/password`, { body: { currentPassword, newPassword } })

export const changeEmail = (email: string | null, currentPassword: string) =>
  json<User>('PUT', `${V1}/me/email`, { body: { email, currentPassword } })

export const resendVerification = () => noContent('POST', `${V1}/me/email/verification`)

export const getUsage = () => json<Usage>('GET', `${V1}/me/usage`)

export const exportAccount = () => blob('GET', `${V1}/me/export`)

export const deleteAccount = (currentPassword: string) =>
  noContent('POST', `${V1}/me/delete`, { body: { currentPassword } })

export const verifyEmail = (token: string) =>
  noContent('POST', `${V1}/auth/email/verify`, { body: { token }, auth: false })

export const forgotPassword = (email: string) =>
  noContent('POST', `${V1}/auth/password/forgot`, { body: { email }, auth: false })

export const resetPassword = (token: string, newPassword: string) =>
  noContent('POST', `${V1}/auth/password/reset`, { body: { token, newPassword }, auth: false })

// --- devices ---------------------------------------------------------------------------------

export const listDevices = () => json<{ devices: Device[] }>('GET', `${V1}/devices`)

export const renameDevice = (id: string, name: string) =>
  json<Device>('PATCH', `${V1}/devices/${encodeURIComponent(id)}`, { body: { name } })

export const signOutDevice = (id: string) =>
  noContent('DELETE', `${V1}/devices/${encodeURIComponent(id)}`)

// --- library ---------------------------------------------------------------------------------

export interface LibraryQuery {
  q?: string
  category?: string
  archived?: 'exclude' | 'include' | 'only'
  sort?: 'recent' | 'title' | 'added'
  offset?: number
  limit?: number
}

export const listLibrary = (query: LibraryQuery, signal?: AbortSignal) =>
  json<LibraryPage>('GET', `${V1}/library`, signal ? { query: { ...query }, signal } : { query: { ...query } })

export const getLibraryEntry = (key: string) =>
  json<LibraryDetail>('GET', `${V1}/library/${encodeURIComponent(key)}`)

export const listCategories = () => json<{ categories: Category[] }>('GET', `${V1}/categories`)

// --- social: people ---------------------------------------------------------------------------

const userPath = (list: 'following' | 'blocks', id: string) =>
  `${V1}/me/${list}/${encodeURIComponent(id)}`

export const searchUsers = (q: string, limit?: number, signal?: AbortSignal) =>
  json<UserList>('GET', `${V1}/users`, signal ? { query: { q, limit }, signal } : { query: { q, limit } })

export type Relation = 'following' | 'followers' | 'blocks'

export const listRelation = (relation: Relation, query: { offset?: number; limit?: number }) =>
  json<UserPage>('GET', `${V1}/me/${relation}`, { query: { ...query } })

export const followUser = (id: string) => noContent('PUT', userPath('following', id))
export const unfollowUser = (id: string) => noContent('DELETE', userPath('following', id))
export const blockUser = (id: string) => noContent('PUT', userPath('blocks', id))
export const unblockUser = (id: string) => noContent('DELETE', userPath('blocks', id))

export const getSharingPreferences = () => json<SharingPreferences>('GET', `${V1}/me/sharing`)

export const setSharingPreferences = (receiveFrom: ReceiveFrom) =>
  json<SharingPreferences>('PUT', `${V1}/me/sharing`, { body: { receiveFrom } })

// --- social: shares ---------------------------------------------------------------------------

export interface ShareQuery {
  box?: 'inbox' | 'sent'
  status?: ShareStatus
  offset?: number
  limit?: number
}

export const listShares = (query: ShareQuery) =>
  json<SharePage>('GET', `${V1}/shares`, { query: { ...query } })

export const createShare = (body: ShareRequest) => json<Share>('POST', `${V1}/shares`, { body })

export const getShareSummary = () => json<{ pending: number }>('GET', `${V1}/shares/summary`)

const sharePath = (id: string) => `${V1}/shares/${encodeURIComponent(id)}`

export const acceptShare = (id: string) => json<AcceptedShare>('POST', `${sharePath(id)}/accept`)
export const dismissShare = (id: string) => json<Share>('POST', `${sharePath(id)}/dismiss`)
export const deleteShare = (id: string) => noContent('DELETE', sharePath(id))

// --- reviews ----------------------------------------------------------------------------------

export type ReviewSort = 'newest' | 'helpful'

const workPath = (hash: string) => `${V1}/works/${encodeURIComponent(hash)}`
const reviewPath = (id: string) => `${V1}/reviews/${encodeURIComponent(id)}`
const replyPath = (id: string) => `${V1}/replies/${encodeURIComponent(id)}`

// The three read endpoints below also work without a token while visitor browsing is on.
export const getWork = (hash: string) => json<WorkPage>('GET', workPath(hash))

export const listWorkReviews = (
  hash: string,
  query: { sort?: ReviewSort; offset?: number; limit?: number },
) => json<ReviewPage>('GET', `${workPath(hash)}/reviews`, { query: { ...query } })

export const putReview = (hash: string, body: ReviewInput) =>
  json<Review>('PUT', `${workPath(hash)}/review`, { body })

export const deleteReview = (hash: string) => noContent('DELETE', `${workPath(hash)}/review`)

export const listMyReviews = (query: { offset?: number; limit?: number }) =>
  json<ReviewPage>('GET', `${V1}/me/reviews`, { query: { ...query } })

export const markHelpful = (reviewId: string) =>
  json<HelpfulVote>('PUT', `${reviewPath(reviewId)}/helpful`)
export const unmarkHelpful = (reviewId: string) =>
  json<HelpfulVote>('DELETE', `${reviewPath(reviewId)}/helpful`)

export const listReplies = (reviewId: string, query: { offset?: number; limit?: number }) =>
  json<ReplyPage>('GET', `${reviewPath(reviewId)}/replies`, { query: { ...query } })

export const createReply = (reviewId: string, body: string) =>
  json<Reply>('POST', `${reviewPath(reviewId)}/replies`, { body: { body } })

export const deleteReply = (replyId: string) => noContent('DELETE', replyPath(replyId))

export const reportReview = (reviewId: string, body: ReportInput) =>
  json<Report>('POST', `${reviewPath(reviewId)}/report`, { body })
export const reportReply = (replyId: string, body: ReportInput) =>
  json<Report>('POST', `${replyPath(replyId)}/report`, { body })

// --- moderation ------------------------------------------------------------------------------

const MOD = `${V1}/mod`

export const modListReports = (query: { status?: 'open' | 'resolved'; offset?: number; limit?: number }) =>
  json<ModReportPage>('GET', `${MOD}/reports`, { query: { ...query } })

export const modResolveReport = (id: string, action: ResolveAction) =>
  json<{ status: 'resolved'; resolution: 'dismissed' | 'hidden' | 'deleted' }>(
    'POST',
    `${MOD}/reports/${encodeURIComponent(id)}/resolve`,
    { body: { action } },
  )

export const modListReviews = (query: { status?: 'hidden' | 'visible'; offset?: number; limit?: number }) =>
  json<ReviewPage>('GET', `${MOD}/reviews`, { query: { ...query } })
export const modListReplies = (query: { status?: 'hidden' | 'visible'; offset?: number; limit?: number }) =>
  json<ReplyPage>('GET', `${MOD}/replies`, { query: { ...query } })

export const modUnhideReview = (id: string) =>
  json<Review>('POST', `${MOD}/reviews/${encodeURIComponent(id)}/unhide`)
export const modUnhideReply = (id: string) =>
  json<Reply>('POST', `${MOD}/replies/${encodeURIComponent(id)}/unhide`)
export const modDeleteReview = (id: string, reason?: string) =>
  noContent('DELETE', `${MOD}/reviews/${encodeURIComponent(id)}`, reason ? { body: { reason } } : {})
export const modDeleteReply = (id: string, reason?: string) =>
  noContent('DELETE', `${MOD}/replies/${encodeURIComponent(id)}`, reason ? { body: { reason } } : {})

export const modSuspendUser = (id: string, reason: string) =>
  noContent('POST', `${MOD}/users/${encodeURIComponent(id)}/suspend`, { body: { reason } })
export const modUnsuspendUser = (id: string) =>
  noContent('POST', `${MOD}/users/${encodeURIComponent(id)}/unsuspend`)

// --- admin -----------------------------------------------------------------------------------

export const adminOverview = () => json<AdminOverview>('GET', `${V1}/admin/overview`)

export const adminAcceptRpId = () => noContent('POST', `${V1}/admin/passkeys/rp-id/accept`)

export const adminListUsers = (query: { q?: string; offset?: number; limit?: number }) =>
  json<Paged<AdminUser>>('GET', `${V1}/admin/users`, { query: { ...query } })

export const adminUpdateUser = (id: string, patch: AdminUserPatch) =>
  json<AdminUser>('PATCH', `${V1}/admin/users/${encodeURIComponent(id)}`, { body: patch })

export const adminDeleteUser = (id: string) =>
  noContent('DELETE', `${V1}/admin/users/${encodeURIComponent(id)}`)

export const adminSignOutUser = (id: string) =>
  noContent('POST', `${V1}/admin/users/${encodeURIComponent(id)}/sign-out`)

export const adminListInvites = () => json<{ invites: Invite[] }>('GET', `${V1}/admin/invites`)

export const adminCreateInvite = (body: {
  maxUses?: number
  expiresInHours?: number | null
  note?: string | null
}) => json<{ invite: Invite; code: string }>('POST', `${V1}/admin/invites`, { body })

export const adminDeleteInvite = (id: string) =>
  noContent('DELETE', `${V1}/admin/invites/${encodeURIComponent(id)}`)

export const adminGetSettings = () => json<AdminSettings>('GET', `${V1}/admin/settings`)

export const adminUpdateSettings = (patch: InstanceSettingsPatch) =>
  json<AdminSettings>('PATCH', `${V1}/admin/settings`, { body: patch })

export const adminListAudit = (query: { offset?: number; limit?: number }) =>
  json<Paged<AuditEntry>>('GET', `${V1}/admin/audit`, { query: { ...query } })

export const adminRecoveryLink = (userId: string) =>
  json<RecoveryLink>('POST', `${V1}/admin/users/${encodeURIComponent(userId)}/recovery-link`)

// --- passkeys, passwords, reauth ---------------------------------------------------------------

export const listPasskeys = () => json<{ passkeys: Passkey[] }>('GET', `${V1}/me/passkeys`)

export const renamePasskey = (id: string, name: string) =>
  json<Passkey>('PATCH', `${V1}/me/passkeys/${encodeURIComponent(id)}`, { body: { name } })

export const deletePasskey = (id: string) =>
  noContent('DELETE', `${V1}/me/passkeys/${encodeURIComponent(id)}`)

export const passkeyRegisterOptions = () =>
  json<PasskeyOptions>('POST', `${V1}/me/passkeys/register/options`)

export const passkeyRegisterVerify = (body: {
  ceremonyId: string
  credential: Record<string, unknown>
  name?: string
}) => json<Passkey>('POST', `${V1}/me/passkeys/register/verify`, { body })

/** Sets the first password of a passkey-only account (needs a recent reauth) or changes it. */
export const setPassword = (newPassword: string, currentPassword?: string) =>
  noContent('PUT', `${V1}/me/password`, {
    body: currentPassword ? { currentPassword, newPassword } : { newPassword },
  })

export const removePassword = () => noContent('DELETE', `${V1}/me/password`)

/**
 * Options for a passkey confirmation. The ceremony belongs to this session and to `intent`:
 * 'reauth' (default) is finished at /web/reauth, 'app_auth' at /web/app-auth/complete.
 */
export const reauthOptions = (intent: 'reauth' | 'app_auth' = 'reauth') =>
  json<PasskeyOptions>('POST', `${V1}/web/reauth/options`, { body: { intent } })

export const reauth = (body: { password: string } | { ceremonyId: string; credential: Record<string, unknown> }) =>
  noContent('POST', `${V1}/web/reauth`, { body })

export const webPasskeyLoginOptions = () =>
  json<PasskeyOptions>('POST', `${V1}/web/passkey/options`, { auth: false })

export const webPasskeyLoginVerify = (body: {
  ceremonyId: string
  credential: Record<string, unknown>
  attemptId?: string
}) => json<WebSession>('POST', `${V1}/web/passkey/verify`, { body, auth: false, timeoutMs: LOCKED_REQUEST_TIMEOUT_MS })

export interface PasskeySignupInput {
  username: string
  email?: string | null
  inviteCode?: string | null
  setupCode?: string | null
}

export const webPasskeySignupOptions = (body: PasskeySignupInput) =>
  json<PasskeyOptions>('POST', `${V1}/web/register/passkey/options`, { body, auth: false })

export const webPasskeySignupVerify = (
  body: PasskeySignupInput & { ceremonyId: string; credential: Record<string, unknown>; name?: string; attemptId?: string },
) => json<WebSession>('POST', `${V1}/web/register/passkey/verify`, { body, auth: false, timeoutMs: LOCKED_REQUEST_TIMEOUT_MS })

export const redeemRecovery = (token: string, newPassword: string) =>
  noContent('POST', `${V1}/auth/recovery/redeem`, { body: { token, newPassword }, auth: false })

export const appAuthComplete = (body: AppAuthCompleteRequest) =>
  json<AppAuthCompleteResponse>('POST', `${V1}/web/app-auth/complete`, { body })

// --- end-to-end encryption ---------------------------------------------------------------------

export const getE2ee = () => json<E2eeState>('GET', `${V1}/me/e2ee`)

/** Aborts the account's staging encryption transition (any device may; docs/spec/e2ee.md section 10.3.7). */
export const abortE2eeTransition = (id: string) => noContent('DELETE', `${V1}/me/e2ee/transitions/${id}`)

/** PUT keyring with `If-Match`; answers the new version. */
export const putKeyring = (keyring: unknown, version: number) =>
  json<{ keyringVersion: number }>('PUT', `${V1}/me/e2ee/keyring`, {
    body: keyring,
    headers: { 'If-Match': `"${version}"` },
  })
