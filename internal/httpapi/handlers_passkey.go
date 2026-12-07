package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/google/uuid"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/config"
)

// webOrigin rejects a cross-site browser request before the handler runs (docs/spec/web.md).
func (s *Server) webOrigin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if e := s.checkOrigin(r); e != nil {
			writeAPIError(w, e)
			return
		}
		h(w, r)
	}
}

// ceremonyBody is the request that finishes a ceremony: the id from the options response and the
// PublicKeyCredential the browser (or the platform) produced, as JSON.
type ceremonyBody struct {
	CeremonyID uuid.UUID       `json:"ceremonyId"`
	Credential json.RawMessage `json:"credential"`
}

func (s *Server) writeOptions(w http.ResponseWriter, r *http.Request, o *auth.CeremonyOptions, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

// --- passkeys of the signed-in account ---

func (s *Server) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	o, err := s.auth.BeginPasskeyRegistration(r.Context(), p)
	s.writeOptions(w, r, o, err)
}

func (s *Server) handlePasskeyRegisterVerify(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		ceremonyBody
		Name string `json:"name"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	pk, err := s.auth.FinishPasskeyRegistration(r.Context(), p, in.CeremonyID, in.Credential, in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, pk)
}

func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.auth.ListPasskeys(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list})
}

func (s *Server) handleRenamePasskey(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "passkeyId", "passkey")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	pk, err := s.auth.RenamePasskey(r.Context(), p, id, in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pk)
}

func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "passkeyId", "passkey")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.auth.DeletePasskey(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemovePassword(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if err := s.auth.RemovePassword(r.Context(), p); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- reauth ---

func (s *Server) handleReauthOptions(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	// The body is optional: {"intent": "reauth" | "app_auth"}, default reauth.
	var in struct {
		Intent string `json:"intent"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSmallBody))
	if err != nil {
		s.fail(w, r, apierr.BadRequest("request body could not be read"))
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			s.fail(w, r, apierr.BadRequest("request body is not valid JSON of the expected shape"))
			return
		}
	}
	o, err := s.auth.BeginReauth(r.Context(), p, in.Intent)
	s.writeOptions(w, r, o, err)
}

func (s *Server) handleReauth(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		ceremonyBody
		Password string `json:"password"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	err := s.auth.Reauth(r.Context(), p, auth.ReauthInput{Password: in.Password, CeremonyID: in.CeremonyID, Credential: in.Credential})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- signing in ---

func (s *Server) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	o, err := s.auth.BeginPasskeyLogin(r.Context())
	s.writeOptions(w, r, o, err)
}

func (s *Server) handleAppPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ceremonyBody
		Device *auth.DeviceInfo `json:"device"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	sess, err := s.auth.PasskeyLogin(r.Context(), auth.PasskeyLoginInput{CeremonyID: in.CeremonyID, Credential: in.Credential, Device: in.Device})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleWebPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ceremonyBody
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
	sess, err := s.auth.PasskeyLogin(r.Context(), auth.PasskeyLoginInput{CeremonyID: in.CeremonyID, Credential: in.Credential, Device: dev})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.webSessionResponse(w, r, http.StatusOK, sess, browser)
}

// --- registering with a passkey only ---

func (s *Server) handlePasskeySignupOptions(w http.ResponseWriter, r *http.Request) {
	var in auth.PasskeySignupInput
	var body struct {
		Username   string  `json:"username"`
		Email      *string `json:"email"`
		InviteCode *string `json:"inviteCode"`
		SetupCode  *string `json:"setupCode"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	in = auth.PasskeySignupInput{Username: body.Username, Email: body.Email, InviteCode: body.InviteCode, SetupCode: body.SetupCode}
	o, err := s.auth.BeginPasskeySignup(r.Context(), in)
	s.writeOptions(w, r, o, err)
}

type signupVerifyBody struct {
	ceremonyBody
	Name       string  `json:"name"`
	InviteCode *string `json:"inviteCode"`
	SetupCode  *string `json:"setupCode"`
}

func (b signupVerifyBody) finish(device *auth.DeviceInfo) auth.PasskeySignupFinish {
	return auth.PasskeySignupFinish{CeremonyID: b.CeremonyID, Credential: b.Credential, Name: b.Name,
		InviteCode: b.InviteCode, SetupCode: b.SetupCode, Device: device}
}

func (s *Server) handleAppPasskeySignup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		signupVerifyBody
		Device *auth.DeviceInfo `json:"device"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	sess, err := s.auth.FinishPasskeySignup(r.Context(), in.finish(in.Device))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, sess)
}

func (s *Server) handleWebPasskeySignup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		signupVerifyBody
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
	sess, err := s.auth.FinishPasskeySignup(r.Context(), in.finish(dev))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.webSessionResponse(w, r, http.StatusCreated, sess, browser)
}

// --- recovery ---

func (s *Server) handleRecoveryRedeem(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token       string `json:"token"`
		NewPassword string `json:"newPassword"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.auth.RedeemRecovery(r.Context(), in.Token, in.NewPassword); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminRecoveryLink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "userId", "user")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	link, err := s.auth.CreateRecoveryLink(r.Context(), p.UserID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, link)
}

func (s *Server) handleAdminAcceptRPID(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if err := s.auth.AcceptRPID(r.Context(), p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Digital Asset Links ---

// handleAssetLinks serves /.well-known/assetlinks.json for native Android passkeys. It is only
// routed while fingerprints are configured.
func (s *Server) handleAssetLinks(w http.ResponseWriter, _ *http.Request) {
	doc := []map[string]any{{
		"relation": []string{"delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"},
		"target": map[string]any{
			"namespace":                "android_app",
			"package_name":             config.AndroidAppPackage,
			"sha256_cert_fingerprints": s.cfg.AndroidAppFingerprints,
		},
	}}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, doc)
}

// --- browser hand-off for the app (docs/spec/passkey.md section 10) ---

// appDeviceDTO is the device of POST /web/app-auth/complete: name, platform, app version and the
// installation id. Members it does not list, installationSecret included, are ignored whatever their
// type.
type appDeviceDTO struct {
	Name           string  `json:"name"`
	Platform       string  `json:"platform"`
	AppVersion     string  `json:"appVersion"`
	InstallationID *string `json:"installationId"`
}

func (d *appDeviceDTO) info() *auth.DeviceInfo {
	if d == nil {
		return nil
	}
	return &auth.DeviceInfo{Name: d.Name, Platform: d.Platform, AppVersion: d.AppVersion, InstallationIDIn: d.InstallationID}
}

func (s *Server) handleAppAuthComplete(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Intent        string `json:"intent"`
		RedirectURI   string `json:"redirectUri"`
		CodeChallenge string `json:"codeChallenge"`
		State         string `json:"state"`
		// Device is its own type: the address-bar hand-off carries the installation id and nothing
		// secret, so an installationSecret member (of any type) is not read at all.
		Device     *appDeviceDTO   `json:"device"`
		SealedPRF  string          `json:"sealedPrf"`
		CeremonyID *uuid.UUID      `json:"ceremonyId"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	req := auth.AppAuthCompleteInput{Intent: in.Intent, RedirectURI: in.RedirectURI, CodeChallenge: in.CodeChallenge,
		State: in.State, Device: in.Device.info(), SealedPRF: in.SealedPRF}
	if len(in.Credential) > 0 {
		if in.CeremonyID == nil {
			s.fail(w, r, apierr.Validation("ceremonyId is required with credential"))
			return
		}
		req.Assertion = &auth.ReauthInput{CeremonyID: *in.CeremonyID, Credential: in.Credential}
	}
	redirect, err := s.auth.CompleteAppAuth(r.Context(), p, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirectUrl": redirect})
}

// handleAppToken exchanges the hand-off code. The bearer token is optional here: login and
// register need none, enroll and prf need the signed-in app's token.
func (s *Server) handleAppToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		RedirectURI  string `json:"redirect_uri"`
		// InstallationSecret: optional. Absent and null are the same (no secret: a new installation);
		// a string must be 43 characters of base64url; any other type is 422.
		InstallationSecret json.RawMessage `json:"installationSecret"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var p *auth.Principal
	if tok := bearerToken(r); tok != "" {
		var err error
		if p, err = s.auth.Authenticate(r.Context(), tok); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	secret, err := auth.ParseInstallationSecret(in.InstallationSecret)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	resp, err := s.auth.ExchangeAppCode(r.Context(), p, auth.AppTokenInput{Code: in.Code, CodeVerifier: in.CodeVerifier, RedirectURI: in.RedirectURI, InstallationSecret: secret})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
