package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
)

// Cookies of the web session (docs/spec/web.md section 1.1). The session token never changes while
// the session lives; the csrf cookie is derived from it.
const (
	hostSessionCookie   = "__Host-shinsou_session" // HTTPS: Secure, Path=/
	hostCSRFCookie      = "__Host-shinsou_csrf"
	plainSessionCookie  = "shinsou_session" // no TLS: no Secure, Path=/api/v1/web
	plainCSRFCookie     = "shinsou_csrf"    // Path=/
	legacyRefreshCookie = "shinsou_refresh" // the old design: cleared, never read as a session
	deviceCookie        = "shinsou_device"
	webAPIPath          = "/api/v1/web"
)

// webSessionRe is the shape of a web session token (32 bytes, base64url).
var webSessionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// webSession is WebSession in the API: a Session without the refresh token, which only ever
// travels in the HttpOnly cookie.
type webSession struct {
	AccessToken          string      `json:"accessToken"`
	AccessTokenExpiresAt int64       `json:"accessTokenExpiresAt"`
	UserID               uuid.UUID   `json:"userId"`
	SessionID            uuid.UUID   `json:"sessionId"`
	SessionExpiresAt     int64       `json:"sessionExpiresAt,omitempty"`
	AttemptID            string      `json:"attemptId,omitempty"`
	User                 auth.User   `json:"user"`
	Device               auth.Device `json:"device"`
}

type webTokens struct {
	AccessToken          string    `json:"accessToken"`
	AccessTokenExpiresAt int64     `json:"accessTokenExpiresAt"`
	UserID               uuid.UUID `json:"userId"`
	SessionID            uuid.UUID `json:"sessionId"`
	SessionExpiresAt     int64     `json:"sessionExpiresAt,omitempty"`
	// AttemptID is the sign-in attempt id the session was created with (empty when it had none).
	AttemptID string `json:"attemptId,omitempty"`
}

func csrfFailed(msg string) *apierr.Error {
	return apierr.New(http.StatusForbidden, "csrf_failed", msg)
}

// csrfToken is base64url(HMAC-SHA256(csrfKey, "web-session/v1:" || session token)).
func (s *Server) csrfToken(session string) string {
	mac := hmac.New(sha256.New, s.csrfKey)
	mac.Write([]byte("web-session/v1:" + session))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// secure reports whether cookies get the Secure attribute: an https public URL or a TLS request.
func (s *Server) secure(r *http.Request) bool {
	return strings.HasPrefix(s.cfg.PublicURL, "https://") || r.TLS != nil
}

// originOf returns scheme://host of a URL, or "".
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// checkOrigin rejects a cross-site browser request. A request without Origin passes (non-browser
// clients); one whose Origin is neither the request's own origin nor the public URL's does not.
func (s *Server) checkOrigin(r *http.Request) *apierr.Error {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// No Origin: a browser still says where the request comes from in Sec-Fetch-Site; anything but
		// same-origin is refused. A client that sends neither is not a browser: the csrf token decides.
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
			return csrfFailed("cross-site request rejected")
		}
		return nil
	}
	origin = strings.ToLower(origin)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if origin == scheme+"://"+strings.ToLower(r.Host) {
		return nil
	}
	if pub := originOf(s.cfg.PublicURL); pub != "" && origin == pub {
		return nil
	}
	return csrfFailed("cross-origin request rejected")
}

// sessionCookie returns the web session token the browser sent. Over TLS only the __Host- cookie
// counts: that prefix is what keeps a cookie planted from a parent domain or a sibling site (which
// cannot carry it) from being taken for ours, and so from logging the browser in as someone else. Without
// TLS (no such prefix is possible) the plain name is read. A value of the wrong shape counts as none.
func (s *Server) sessionCookie(r *http.Request) string {
	names := []string{plainSessionCookie}
	if s.secure(r) {
		names = []string{hostSessionCookie}
	}
	for _, name := range names {
		if c, err := r.Cookie(name); err == nil && webSessionRe.MatchString(c.Value) {
			return c.Value
		}
	}
	return ""
}

// hasLegacyCookie reports whether the browser still holds the old design's refresh cookie.
func hasLegacyCookie(r *http.Request) bool {
	c, err := r.Cookie(legacyRefreshCookie)
	return err == nil && c.Value != ""
}

// setSessionCookies sets the session and csrf cookies for a session that ends at expiresAtMs, and
// clears the old design's cookies. With TLS (a https public URL, or a TLS request) the names carry the
// __Host- prefix; without it the plain names are used (docs/spec/web.md section 1.1).
func (s *Server) setSessionCookies(w http.ResponseWriter, r *http.Request, token string, expiresAtMs int64) {
	maxAge := int(time.Until(time.UnixMilli(expiresAtMs)).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	csrf := s.csrfToken(token)
	if s.secure(r) {
		http.SetCookie(w, &http.Cookie{Name: hostSessionCookie, Value: token, Path: "/", MaxAge: maxAge,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		http.SetCookie(w, &http.Cookie{Name: hostCSRFCookie, Value: csrf, Path: "/", MaxAge: maxAge,
			Secure: true, SameSite: http.SameSiteStrictMode})
	} else {
		http.SetCookie(w, &http.Cookie{Name: plainSessionCookie, Value: token, Path: webAPIPath, MaxAge: maxAge,
			HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.SetCookie(w, &http.Cookie{Name: plainCSRFCookie, Value: csrf, Path: "/", MaxAge: maxAge,
			SameSite: http.SameSiteStrictMode})
	}
	s.clearLegacyCookies(w, r)
}

// clearLegacyCookies clears the old design's cookies (and, over TLS, the plain csrf cookie that
// shared its name).
func (s *Server) clearLegacyCookies(w http.ResponseWriter, r *http.Request) {
	secure := s.secure(r)
	http.SetCookie(w, &http.Cookie{Name: legacyRefreshCookie, Value: "", Path: webAPIPath, MaxAge: -1,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	if secure {
		http.SetCookie(w, &http.Cookie{Name: plainCSRFCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, SameSite: http.SameSiteLaxMode})
	}
}

// clearSessionCookies clears the session and csrf cookies under both names, and the legacy ones. The
// __Host- names are cleared only over TLS (a browser ignores a Secure cookie from a plain http page).
func (s *Server) clearSessionCookies(w http.ResponseWriter, r *http.Request) {
	secure := s.secure(r)
	if secure {
		http.SetCookie(w, &http.Cookie{Name: hostSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		http.SetCookie(w, &http.Cookie{Name: hostCSRFCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, SameSite: http.SameSiteStrictMode})
	}
	http.SetCookie(w, &http.Cookie{Name: plainSessionCookie, Value: "", Path: webAPIPath, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: plainCSRFCookie, Value: "", Path: "/", MaxAge: -1, Secure: secure, SameSite: http.SameSiteStrictMode})
	s.clearLegacyCookies(w, r)
}

// checkCSRF compares the X-CSRF-Token header with the value recomputed from the session cookie.
func (s *Server) checkCSRF(r *http.Request, session string) *apierr.Error {
	got := r.Header.Get("X-CSRF-Token")
	want := s.csrfToken(session)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return csrfFailed("missing or wrong X-CSRF-Token header")
	}
	return nil
}

// deviceCookieMaxAge is the longest lifetime browsers accept for a cookie (400 days).
const deviceCookieMaxAge = 400 * 24 * 60 * 60

var deviceCookieRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// browserID returns the value of this browser's device cookie, a new one when it has none.
func browserID(r *http.Request) string {
	if c, err := r.Cookie(deviceCookie); err == nil && deviceCookieRe.MatchString(c.Value) {
		return c.Value
	}
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// syncDeviceIDFor derives the browser's sync device id from its device cookie.
func syncDeviceIDFor(browser string) string {
	sum := sha256.Sum256([]byte(browser))
	return "web-" + hex.EncodeToString(sum[:6])
}

// webSessionResponse answers a sign-in. The browser keeps its device cookie past sign-out, so the
// next sign-in is the same device; the session it held until now, if any, ends.
func (s *Server) webSessionResponse(w http.ResponseWriter, r *http.Request, status int, sess *auth.Session, browser string) {
	// The session this browser held until now ended in the sign-in's own transaction (DeviceInfo.RetireWebToken).
	http.SetCookie(w, &http.Cookie{Name: deviceCookie, Value: browser, Path: webAPIPath, MaxAge: deviceCookieMaxAge,
		HttpOnly: true, Secure: s.secure(r), SameSite: http.SameSiteLaxMode})
	s.setSessionCookies(w, r, sess.WebToken, sess.WebExpiresAt)
	writeJSON(w, status, webSession{AccessToken: sess.AccessToken, AccessTokenExpiresAt: sess.AccessTokenExpiresAt,
		UserID: sess.UserID, SessionID: sess.SessionID, SessionExpiresAt: sess.WebExpiresAt, AttemptID: sess.WebAttemptID, User: sess.User, Device: sess.Device})
}

// attemptIDRe is the shape of a sign-in attempt id: a client-made random id (16 to 64 base64url characters).
var attemptIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// deviceFor builds the device record of a browser session. attempt is the client's sign-in attempt id
// (optional): the session records it, so a client that did not get the answer can ask later whether this
// attempt is the session it holds (docs/spec/web.md section 1.3). The session the browser holds now
// (its cookie) travels with the device: it ends in the same transaction as the new one starts.
func (s *Server) deviceFor(r *http.Request, name, attempt *string, browser string) (*auth.DeviceInfo, error) {
	n := ""
	if name != nil {
		n = strings.TrimSpace(*name)
	}
	if n == "" {
		n = deviceNameFromUA(r.UserAgent())
	} else if utf8.RuneCountInString(n) > 64 {
		return nil, apierr.Validation("deviceName must be at most 64 characters")
	}
	d := &auth.DeviceInfo{Name: n, Platform: "web", SyncDeviceID: syncDeviceIDFor(browser), Web: true}
	if attempt != nil {
		if !attemptIDRe.MatchString(*attempt) {
			return nil, apierr.Validation("attemptId must be 16 to 64 characters of A-Z, a-z, 0-9, - and _")
		}
		d.AttemptID = *attempt
	}
	d.RetireWebToken = s.sessionCookie(r)
	return d, nil
}

func (s *Server) handleWebRegister(w http.ResponseWriter, r *http.Request) {
	if e := s.checkOrigin(r); e != nil {
		writeAPIError(w, e)
		return
	}
	var in struct {
		Username   string  `json:"username"`
		Password   string  `json:"password"`
		Email      *string `json:"email"`
		InviteCode *string `json:"inviteCode"`
		SetupCode  *string `json:"setupCode"`
		DeviceName *string `json:"deviceName"`
		AttemptID  *string `json:"attemptId"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	browser := browserID(r)
	dev, err := s.deviceFor(r, in.DeviceName, in.AttemptID, browser)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sess, err := s.auth.Register(r.Context(), auth.RegisterInput{Username: in.Username, Password: in.Password, Email: in.Email,
		InviteCode: in.InviteCode, SetupCode: in.SetupCode, Device: dev})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.webSessionResponse(w, r, http.StatusCreated, sess, browser)
}

func (s *Server) handleWebLogin(w http.ResponseWriter, r *http.Request) {
	if e := s.checkOrigin(r); e != nil {
		writeAPIError(w, e)
		return
	}
	var in struct {
		Username   string  `json:"username"`
		Password   string  `json:"password"`
		DeviceName *string `json:"deviceName"`
		AttemptID  *string `json:"attemptId"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	browser := browserID(r)
	dev, err := s.deviceFor(r, in.DeviceName, in.AttemptID, browser)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sess, err := s.auth.Login(r.Context(), auth.LoginInput{Username: in.Username, Password: in.Password, Device: dev})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.webSessionResponse(w, r, http.StatusOK, sess, browser)
}

func (s *Server) handleWebRefresh(w http.ResponseWriter, r *http.Request) {
	if e := s.checkOrigin(r); e != nil {
		writeAPIError(w, e)
		return
	}
	// Refresh never writes or clears the session cookies, whatever it answers: a reply that is slow can
	// land after the browser signed in again, and must not wipe the new session. (The old design's
	// shinsou_refresh cookie is not a session cookie and is cleared.) A client that is refused treats
	// itself as signed out; the cookie is replaced by the next sign-in or cleared by a sign-out.
	token := s.sessionCookie(r)
	if token == "" {
		if hasLegacyCookie(r) {
			s.clearLegacyCookies(w, r)
			writeAPIError(w, auth.ErrSessionExpired())
			return
		}
		writeAPIError(w, apierr.Unauthorized("no web session"))
		return
	}
	if e := s.checkCSRF(r, token); e != nil {
		writeAPIError(w, e)
		return
	}
	res, err := s.auth.WebRefresh(r.Context(), token)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// no Set-Cookie: nothing rotates
	writeJSON(w, http.StatusOK, webTokens{AccessToken: res.AccessToken, AccessTokenExpiresAt: res.AccessTokenExpiresAt,
		UserID: res.UserID, SessionID: res.SessionID, SessionExpiresAt: res.SessionExpiresAt, AttemptID: res.AttemptID})
}

func (s *Server) handleWebLogout(w http.ResponseWriter, r *http.Request) {
	if e := s.checkOrigin(r); e != nil {
		writeAPIError(w, e)
		return
	}
	if token := s.sessionCookie(r); token != "" {
		if e := s.checkCSRF(r, token); e != nil {
			writeAPIError(w, e)
			return
		}
		// The tab says which sign-in it remembers (optional, for older clients): a logout of an
		// earlier sign-in must not end, or clear the cookies of, the newer one.
		var in struct {
			SessionID *uuid.UUID `json:"sessionId"`
		}
		if r.ContentLength != 0 {
			if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil && !errors.Is(err, io.EOF) {
				s.fail(w, r, err)
				return
			}
		}
		signedOut, err := s.auth.LogoutWebSession(r.Context(), token, in.SessionID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !signedOut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	s.clearSessionCookies(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// deviceNameFromUA turns a User-Agent into a short label such as "Chrome on macOS".
func deviceNameFromUA(ua string) string {
	browser := ""
	switch {
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "EdgA/") || strings.Contains(ua, "EdgiOS/"):
		browser = "Edge"
	case strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera"):
		browser = "Opera"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		browser = "Safari"
	}
	osName := ""
	switch {
	case strings.Contains(ua, "Android"):
		osName = "Android"
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") || strings.Contains(ua, "iPod"):
		osName = "iOS"
	case strings.Contains(ua, "Windows"):
		osName = "Windows"
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		osName = "macOS"
	case strings.Contains(ua, "CrOS"):
		osName = "ChromeOS"
	case strings.Contains(ua, "Linux"):
		osName = "Linux"
	}
	switch {
	case browser != "" && osName != "":
		return browser + " on " + osName
	case browser != "":
		return browser
	default:
		return "Web browser"
	}
}
