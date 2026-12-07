// Package httpapi exposes the services over HTTP as described in api/openapi.yaml.
package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aluo96078/shinsou_sync_service/internal/account"
	"github.com/aluo96078/shinsou_sync_service/internal/admin"
	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
	"github.com/aluo96078/shinsou_sync_service/internal/e2eesvc"
	"github.com/aluo96078/shinsou_sync_service/internal/instance"
	"github.com/aluo96078/shinsou_sync_service/internal/library"
	"github.com/aluo96078/shinsou_sync_service/internal/mail"
	"github.com/aluo96078/shinsou_sync_service/internal/notify"
	"github.com/aluo96078/shinsou_sync_service/internal/reviews"
	"github.com/aluo96078/shinsou_sync_service/internal/settings"
	"github.com/aluo96078/shinsou_sync_service/internal/social"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// Server wires the services into an http.Handler.
type Server struct {
	cfg         config.Config
	pool        *pgxpool.Pool
	log         *slog.Logger
	version     string
	auth        *auth.Service
	sync        *syncsvc.Service
	hub         *notify.Hub
	authLimiter *Limiter
	pushLimiter *Limiter
	handler     http.Handler

	settings *settings.Store
	mail     *mail.Queue
	account  *account.Service
	library  *library.Service
	admin    *admin.Service
	csrfKey  []byte

	e2ee          *e2eesvc.Service
	social        *social.Service
	socialLimiter *Limiter
	reviews       *reviews.Service
}

const maxSmallBody = 64 << 10

// Option customises New.
type Option func(*options)

type options struct {
	sender mail.Sender
	webFS  fs.FS
}

// WithMailSender replaces the SMTP sender; tests use it to observe outgoing mail. Mail is still
// only sent when the configuration says the server can send it (config.Config.EmailAvailable).
func WithMailSender(m mail.Sender) Option { return func(o *options) { o.sender = m } }

// WithWebFS serves a single-page front end from fsys (rooted at the build output) for every
// GET/HEAD path the API does not claim. Without it the server speaks only the API.
func WithWebFS(fsys fs.FS) Option { return func(o *options) { o.webFS = fsys } }

// New builds the server. It loads (or creates) the JWT signing key and the CSRF key, and loads the
// runtime settings.
func New(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, log *slog.Logger, version string, opts ...Option) (*Server, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	key, err := instance.SigningKey(ctx, pool)
	if err != nil {
		return nil, err
	}
	csrfKey, err := instance.CSRFKey(ctx, pool)
	if err != nil {
		return nil, err
	}
	live := settings.New(pool, cfg)
	if err := live.Load(ctx); err != nil {
		return nil, err
	}
	sender := o.sender
	if sender == nil && cfg.EmailAvailable() {
		sender, err = mail.NewSMTPSender(mail.SMTPFromConfig(cfg))
		if err != nil {
			return nil, err
		}
	}
	queue := mail.NewQueue(sender, cfg.EmailAvailable(), mail.QueueSize, 2, log)

	hasher := auth.NewHasher(cfg.Argon2MemoryKiB, cfg.Argon2Time, cfg.Argon2Threads, 4)
	hub := notify.NewHub()
	authSvc := auth.NewService(pool, cfg, hasher, auth.NewIssuer(key, cfg.AccessTokenTTL)).WithRuntime(live, queue)
	s := &Server{
		cfg:         cfg,
		pool:        pool,
		log:         log,
		version:     version,
		auth:        authSvc,
		sync:        syncsvc.New(pool, hub, cfg.RecordQuota),
		hub:         hub,
		authLimiter: NewLimiter(cfg.AuthRatePerMinute, cfg.AuthRateBurst),
		pushLimiter: NewLimiter(cfg.PushRatePerMinute, cfg.PushRateBurst),
		settings:    live,
		mail:        queue,
		account:     account.New(pool, authSvc, cfg.RecordQuota),
		library:     library.New(pool),
		admin:       admin.New(pool, version, cfg.EmailAvailable()),
		csrfKey:     csrfKey,
	}
	pullKey := hmac.New(sha256.New, csrfKey)
	pullKey.Write([]byte("shx-pull-cursor/v2"))
	s.sync.SetPullKey(pullKey.Sum(nil))
	s.sync.SetE2EEPolicy(func(ctx context.Context, q syncsvc.Querier, lock bool) (bool, error) {
		if lock {
			tx, ok := q.(pgx.Tx)
			if !ok {
				return false, errors.New("httpapi: the policy lock needs a transaction")
			}
			if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock_shared($1)`, settings.E2EEPolicyLockKey); err != nil {
				return false, err
			}
		}
		v, err := live.Fresh(ctx, q)
		return v.E2EE == config.E2EERequired, err
	})
	s.e2ee = e2eesvc.New(pool, hub, authSvc, s.sync, func(ctx context.Context, q auth.Reader) (e2eesvc.Policy, error) {
		v, err := live.Fresh(ctx, q)
		return e2eesvc.Policy{Mode: v.E2EE, Blinding: v.E2EEBlinding, Social: v.E2EESocial}, err
	}, int64(cfg.E2EEStagingMaxBytes))
	authSvc.SetPasskeyRemovedHook(e2eesvc.PasskeyRemoved)
	s.social = social.New(pool, s.sync, func() bool { return live.Get().Sharing == config.SharingEnabled }, cfg.SharesPerDay)
	s.social.SetAcceptGuard(s.e2ee.SocialCheckIn)
	s.socialLimiter = NewLimiter(cfg.SocialRatePerMinute, cfg.SocialRateBurst)
	s.reviews = reviews.New(pool,
		func() bool { return live.Get().Reviews == config.Enabled },
		func() bool { return live.Get().VisitorBrowsing == config.Enabled },
		reviews.Limits{PostsPerDay: cfg.ReviewsPerDay, ReportsPerDay: cfg.ReportsPerDay,
			NewAccountAge: cfg.NewAccountAge, NewAccountPostsPerDay: cfg.NewAccountPostsPerDay})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/shinsou", s.handleInstance)
	mux.HandleFunc("GET /healthz", s.handleHealth)

	mux.HandleFunc("POST /api/v1/auth/register", s.limitAuth(s.handleRegister))
	mux.HandleFunc("POST /api/v1/auth/login", s.limitAuth(s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/refresh", s.limitAuth(s.handleRefresh))
	mux.HandleFunc("POST /api/v1/auth/logout", s.authed(s.handleLogout))
	mux.HandleFunc("GET /api/v1/me", s.authed(s.handleMe))
	mux.HandleFunc("POST /api/v1/me/password", s.authed(s.handleChangePassword))
	mux.HandleFunc("PUT /api/v1/me/password", s.authed(s.handleChangePassword))
	mux.HandleFunc("DELETE /api/v1/me/password", s.authed(s.handleRemovePassword))
	mux.HandleFunc("GET /api/v1/devices", s.authed(s.handleListDevices))
	mux.HandleFunc("PATCH /api/v1/devices/{deviceId}", s.authed(s.handleRenameDevice))
	mux.HandleFunc("DELETE /api/v1/devices/{deviceId}", s.authed(s.handleSignOutDevice))

	mux.HandleFunc("POST /api/v1/auth/email/verify", s.limitAuth(s.handleVerifyEmail))
	mux.HandleFunc("POST /api/v1/auth/password/forgot", s.limitAuth(s.handleForgotPassword))
	mux.HandleFunc("POST /api/v1/auth/password/reset", s.limitAuth(s.handleResetPassword))
	mux.HandleFunc("PUT /api/v1/me/email", s.authed(s.handleChangeEmail))
	mux.HandleFunc("POST /api/v1/me/email/verification", s.authed(s.handleResendVerification))
	mux.HandleFunc("GET /api/v1/me/usage", s.authed(s.handleUsage))
	mux.HandleFunc("GET /api/v1/me/export", s.verified(s.handleExport))
	mux.HandleFunc("POST /api/v1/me/delete", s.authed(s.handleDeleteAccount))

	mux.HandleFunc("POST /api/v1/web/register", s.limitAuth(s.handleWebRegister))
	mux.HandleFunc("POST /api/v1/web/login", s.limitAuth(s.handleWebLogin))
	mux.HandleFunc("POST /api/v1/web/refresh", s.limitAuth(s.handleWebRefresh))
	mux.HandleFunc("POST /api/v1/web/logout", s.handleWebLogout)

	// Passkeys (docs/spec/passkey.md).
	mux.HandleFunc("POST /api/v1/auth/passkey/options", s.limitAuth(s.handlePasskeyLoginOptions))
	mux.HandleFunc("POST /api/v1/auth/passkey/verify", s.limitAuth(s.handleAppPasskeyLogin))
	mux.HandleFunc("POST /api/v1/auth/register/passkey/options", s.limitAuth(s.handlePasskeySignupOptions))
	mux.HandleFunc("POST /api/v1/auth/register/passkey/verify", s.limitAuth(s.handleAppPasskeySignup))
	mux.HandleFunc("POST /api/v1/auth/reauth/options", s.limitAuth(s.authed(s.handleReauthOptions)))
	mux.HandleFunc("POST /api/v1/auth/reauth", s.limitAuth(s.authed(s.handleReauth)))
	mux.HandleFunc("POST /api/v1/auth/recovery/redeem", s.limitAuth(s.handleRecoveryRedeem))
	mux.HandleFunc("POST /api/v1/web/passkey/options", s.limitAuth(s.webOrigin(s.handlePasskeyLoginOptions)))
	mux.HandleFunc("POST /api/v1/web/passkey/verify", s.limitAuth(s.webOrigin(s.handleWebPasskeyLogin)))
	mux.HandleFunc("POST /api/v1/web/register/passkey/options", s.limitAuth(s.webOrigin(s.handlePasskeySignupOptions)))
	mux.HandleFunc("POST /api/v1/web/register/passkey/verify", s.limitAuth(s.webOrigin(s.handleWebPasskeySignup)))
	mux.HandleFunc("POST /api/v1/web/reauth/options", s.limitAuth(s.webOrigin(s.authed(s.handleReauthOptions))))
	mux.HandleFunc("POST /api/v1/web/reauth", s.limitAuth(s.webOrigin(s.authed(s.handleReauth))))
	mux.HandleFunc("POST /api/v1/web/app-auth/complete", s.limitAuth(s.webOrigin(s.authed(s.handleAppAuthComplete))))
	mux.HandleFunc("POST /api/v1/auth/app/token", s.limitAuth(s.handleAppToken))
	mux.HandleFunc("POST /api/v1/me/passkeys/register/options", s.authed(s.handlePasskeyRegisterOptions))
	mux.HandleFunc("POST /api/v1/me/passkeys/register/verify", s.authed(s.handlePasskeyRegisterVerify))
	mux.HandleFunc("GET /api/v1/me/passkeys", s.authed(s.handleListPasskeys))
	mux.HandleFunc("PATCH /api/v1/me/passkeys/{passkeyId}", s.authed(s.handleRenamePasskey))
	mux.HandleFunc("DELETE /api/v1/me/passkeys/{passkeyId}", s.authed(s.handleDeletePasskey))
	if len(cfg.AndroidAppFingerprints) > 0 {
		mux.HandleFunc("GET /.well-known/assetlinks.json", s.handleAssetLinks)
	}

	// End-to-end encryption (docs/spec/e2ee.md section 10).
	mux.HandleFunc("GET /api/v1/me/e2ee", s.authed(s.handleE2EEGet))
	mux.HandleFunc("PUT /api/v1/me/e2ee/keyring", s.authed(s.handlePutKeyring))
	mux.HandleFunc("POST /api/v1/me/e2ee/transitions", s.authed(s.handleStartTransition))
	mux.HandleFunc("GET /api/v1/me/e2ee/transitions/{transitionId}", s.authed(s.handleGetTransition))
	mux.HandleFunc("GET /api/v1/me/e2ee/transitions/{transitionId}/source", s.authed(s.handleTransitionSource))
	mux.HandleFunc("POST /api/v1/me/e2ee/transitions/{transitionId}/records", s.authed(s.handleStageRecords))
	mux.HandleFunc("POST /api/v1/me/e2ee/transitions/{transitionId}/commit", s.authed(s.handleCommitTransition))
	mux.HandleFunc("DELETE /api/v1/me/e2ee/transitions/{transitionId}", s.authed(s.handleAbortTransition))
	mux.HandleFunc("POST /api/v1/me/e2ee/reset", s.authed(s.handleReset))
	mux.HandleFunc("POST /api/v1/me/e2ee/handoffs", s.authed(s.handleCreateHandoff))
	mux.HandleFunc("GET /api/v1/me/e2ee/handoffs", s.authed(s.handleListHandoffs))
	mux.HandleFunc("POST /api/v1/me/e2ee/handoffs/{handoffId}/deliver", s.authed(s.handleDeliverHandoff))
	mux.HandleFunc("GET /api/v1/me/e2ee/handoffs/{handoffId}", s.authed(s.handlePollHandoff))
	mux.HandleFunc("POST /api/v1/works/disclose", s.verified(s.limitSocial(s.handleDisclose)))
	mux.HandleFunc("GET /api/v1/me/disclosures", s.verified(s.handleListDisclosures))
	mux.HandleFunc("DELETE /api/v1/me/disclosures/{hash}", s.verified(s.handleRevokeDisclosure))

	mux.HandleFunc("POST /api/v1/sync/push", s.verified(s.handlePush))
	mux.HandleFunc("GET /api/v1/sync/changes", s.verified(s.handleChanges))
	mux.HandleFunc("GET /api/v1/sync/stream", s.handleStream)

	mux.HandleFunc("GET /api/v1/library", s.verified(s.plaintextOnly(s.handleLibraryList)))
	mux.HandleFunc("GET /api/v1/library/{key}", s.verified(s.plaintextOnly(s.handleLibraryGet)))
	mux.HandleFunc("GET /api/v1/categories", s.verified(s.plaintextOnly(s.handleCategories)))

	mux.HandleFunc("GET /api/v1/users", s.verified(s.limitSocial(s.handleSearchUsers)))
	mux.HandleFunc("GET /api/v1/me/following", s.verified(s.userList(func(sv *social.Service, r *http.Request, me uuid.UUID, off, lim int) (*social.UserPage, error) {
		return sv.Following(r.Context(), me, off, lim)
	})))
	mux.HandleFunc("PUT /api/v1/me/following/{userId}", s.verified(s.userAction(func(sv *social.Service, r *http.Request, me, target uuid.UUID) error {
		return sv.Follow(r.Context(), me, target)
	})))
	mux.HandleFunc("DELETE /api/v1/me/following/{userId}", s.verified(s.userAction(func(sv *social.Service, r *http.Request, me, target uuid.UUID) error {
		return sv.Unfollow(r.Context(), me, target)
	})))
	mux.HandleFunc("GET /api/v1/me/followers", s.verified(s.userList(func(sv *social.Service, r *http.Request, me uuid.UUID, off, lim int) (*social.UserPage, error) {
		return sv.Followers(r.Context(), me, off, lim)
	})))
	mux.HandleFunc("GET /api/v1/me/blocks", s.verified(s.userList(func(sv *social.Service, r *http.Request, me uuid.UUID, off, lim int) (*social.UserPage, error) {
		return sv.Blocks(r.Context(), me, off, lim)
	})))
	mux.HandleFunc("PUT /api/v1/me/blocks/{userId}", s.verified(s.userAction(func(sv *social.Service, r *http.Request, me, target uuid.UUID) error {
		return sv.Block(r.Context(), me, target)
	})))
	mux.HandleFunc("DELETE /api/v1/me/blocks/{userId}", s.verified(s.userAction(func(sv *social.Service, r *http.Request, me, target uuid.UUID) error {
		return sv.Unblock(r.Context(), me, target)
	})))
	mux.HandleFunc("GET /api/v1/me/sharing", s.verified(s.handleGetSharing))
	mux.HandleFunc("PUT /api/v1/me/sharing", s.verified(s.handlePutSharing))
	mux.HandleFunc("GET /api/v1/shares", s.sharing(s.handleListShares))
	mux.HandleFunc("POST /api/v1/shares", s.sharing(s.socialWrite(s.limitSocial(s.handleCreateShare))))
	mux.HandleFunc("GET /api/v1/shares/summary", s.sharing(s.handleShareSummary))
	mux.HandleFunc("DELETE /api/v1/shares/{shareId}", s.sharing(s.socialWrite(s.handleDeleteShare)))
	mux.HandleFunc("POST /api/v1/shares/{shareId}/accept", s.sharing(s.socialWrite(s.handleAcceptShare)))
	mux.HandleFunc("POST /api/v1/shares/{shareId}/dismiss", s.sharing(s.socialWrite(s.shareAction(func(sv *social.Service, r *http.Request, me, id uuid.UUID) (*social.Share, error) {
		return sv.Dismiss(r.Context(), me, id)
	}))))

	mux.HandleFunc("GET /api/v1/works/{hash}", s.reviewsPublic(s.handleWork))
	mux.HandleFunc("GET /api/v1/works/{hash}/reviews", s.reviewsPublic(s.handleWorkReviews))
	mux.HandleFunc("PUT /api/v1/works/{hash}/review", s.reviewing(s.socialWrite(s.limitSocial(s.handlePutReview))))
	mux.HandleFunc("DELETE /api/v1/works/{hash}/review", s.reviewing(s.socialWrite(s.handleDeleteReview)))
	mux.HandleFunc("GET /api/v1/me/reviews", s.reviewing(s.handleMyReviews))
	mux.HandleFunc("PUT /api/v1/reviews/{reviewId}/helpful", s.reviewing(s.socialWrite(s.limitSocial(s.handleHelpful(true)))))
	mux.HandleFunc("DELETE /api/v1/reviews/{reviewId}/helpful", s.reviewing(s.socialWrite(s.handleHelpful(false))))
	mux.HandleFunc("GET /api/v1/reviews/{reviewId}/replies", s.reviewsPublic(s.handleReplies))
	mux.HandleFunc("POST /api/v1/reviews/{reviewId}/replies", s.reviewing(s.socialWrite(s.limitSocial(s.handleCreateReply))))
	mux.HandleFunc("DELETE /api/v1/replies/{replyId}", s.reviewing(s.socialWrite(s.handleDeleteReply)))
	mux.HandleFunc("POST /api/v1/reviews/{reviewId}/report", s.reviewing(s.socialWrite(s.limitSocial(s.handleReport(false)))))
	mux.HandleFunc("POST /api/v1/replies/{replyId}/report", s.reviewing(s.socialWrite(s.limitSocial(s.handleReport(true)))))

	mux.HandleFunc("GET /api/v1/mod/reports", s.moderator(s.handleModReports))
	mux.HandleFunc("POST /api/v1/mod/reports/{reportId}/resolve", s.moderator(s.handleModResolve))
	mux.HandleFunc("GET /api/v1/mod/reviews", s.moderator(s.handleModList(false)))
	mux.HandleFunc("POST /api/v1/mod/reviews/{reviewId}/hide", s.moderator(s.handleModVisibility(false, true)))
	mux.HandleFunc("POST /api/v1/mod/reviews/{reviewId}/unhide", s.moderator(s.handleModVisibility(false, false)))
	mux.HandleFunc("DELETE /api/v1/mod/reviews/{reviewId}", s.moderator(s.handleModRemove(false)))
	mux.HandleFunc("GET /api/v1/mod/replies", s.moderator(s.handleModList(true)))
	mux.HandleFunc("POST /api/v1/mod/replies/{replyId}/hide", s.moderator(s.handleModVisibility(true, true)))
	mux.HandleFunc("POST /api/v1/mod/replies/{replyId}/unhide", s.moderator(s.handleModVisibility(true, false)))
	mux.HandleFunc("DELETE /api/v1/mod/replies/{replyId}", s.moderator(s.handleModRemove(true)))
	mux.HandleFunc("POST /api/v1/mod/users/{userId}/suspend", s.moderator(s.handleModSuspend(true)))
	mux.HandleFunc("POST /api/v1/mod/users/{userId}/unsuspend", s.moderator(s.handleModSuspend(false)))

	mux.HandleFunc("GET /api/v1/admin/overview", s.adminOnly(s.handleAdminOverview))
	mux.HandleFunc("GET /api/v1/admin/users", s.adminOnly(s.handleAdminListUsers))
	mux.HandleFunc("PATCH /api/v1/admin/users/{userId}", s.adminOnly(s.handleAdminUpdateUser))
	mux.HandleFunc("DELETE /api/v1/admin/users/{userId}", s.adminOnly(s.handleAdminDeleteUser))
	mux.HandleFunc("POST /api/v1/admin/users/{userId}/sign-out", s.adminOnly(s.handleAdminSignOutUser))
	mux.HandleFunc("POST /api/v1/admin/users/{userId}/recovery-link", s.adminOnly(s.handleAdminRecoveryLink))
	mux.HandleFunc("POST /api/v1/admin/passkeys/rp-id/accept", s.adminOnly(s.handleAdminAcceptRPID))
	mux.HandleFunc("GET /api/v1/admin/invites", s.adminOnly(s.handleAdminListInvites))
	mux.HandleFunc("POST /api/v1/admin/invites", s.adminOnly(s.handleAdminCreateInvite))
	mux.HandleFunc("DELETE /api/v1/admin/invites/{inviteId}", s.adminOnly(s.handleAdminDeleteInvite))
	mux.HandleFunc("GET /api/v1/admin/settings", s.adminOnly(s.handleAdminGetSettings))
	mux.HandleFunc("PATCH /api/v1/admin/settings", s.adminOnly(s.handleAdminUpdateSettings))
	mux.HandleFunc("GET /api/v1/admin/audit", s.adminOnly(s.handleAdminAudit))

	var root http.Handler = mux
	if o.webFS != nil {
		root = spaFallback(mux, newSPA(o.webFS))
	}
	s.handler = s.wrap(root)
	authSvc.CheckRPID(ctx, log)
	return s, nil
}

// Close stops the background mail workers after letting them finish what is queued.
func (s *Server) Close() { s.mail.Close() }

// WaitMail blocks until every queued mail has been handed to the sender (or failed). It exists so
// tests can observe outgoing mail without sleeping.
func (s *Server) WaitMail() { s.mail.Wait() }

// Handler returns the root handler.
func (s *Server) Handler() http.Handler { return s.handler }

// HTTPServer returns an http.Server for the handler. There is no write timeout because
// streams are long-lived.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

type principalHandler func(w http.ResponseWriter, r *http.Request, p *auth.Principal)

// bearerToken extracts a token from the Authorization header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// authed requires a valid access token for a device that is still signed in.
func (s *Server) authed(h principalHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearerToken(r)
		if tok == "" {
			writeAPIError(w, apierr.Unauthorized("missing bearer token"))
			return
		}
		p, err := s.auth.Authenticate(r.Context(), tok)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		h(w, r, p)
	}
}

// verified is authed plus the email verification gate (docs/spec/web.md section 3).
func (s *Server) verified(h principalHandler) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
		if e := s.verificationGate(p); e != nil {
			writeAPIError(w, e)
			return
		}
		h(w, r, p)
	})
}

// verificationGate is the 403 for an unverified, non-administrator account while the instance
// requires verification; nil otherwise.
func (s *Server) verificationGate(p *auth.Principal) *apierr.Error {
	if p.EmailVerified || p.Role == "admin" || !s.auth.RequiresVerification() {
		return nil
	}
	return apierr.New(http.StatusForbidden, "email_unverified", "verify your email address to use this endpoint")
}

// adminOnly is authed plus a role check; the role comes from the database on every request.
func (s *Server) adminOnly(h principalHandler) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
		if p.Role != "admin" {
			writeAPIError(w, apierr.Forbidden("administrator access is required"))
			return
		}
		h(w, r, p)
	})
}

// SetSyncClock replaces the clock of the sync service; tests use it to expire full-pull cursors.
func (s *Server) SetSyncClock(f func() time.Time) { s.sync.SetClock(f) }
