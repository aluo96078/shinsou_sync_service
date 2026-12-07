package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
	"github.com/aluo96078/shinsou_sync_service/internal/auth"
	"github.com/aluo96078/shinsou_sync_service/internal/e2eesvc"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// e2eeHeader is the request header of clients that support end-to-end encryption.
const e2eeHeader = "Shinsou-E2EE"

// epochHeader is the optional state precondition of push and changes: "<mode>:<epoch>".
const epochHeader = "Shinsou-E2EE-Epoch"

// syncClient reads the E2EE headers of a sync request. A malformed Shinsou-E2EE-Epoch is 400.
func syncClient(r *http.Request) (syncsvc.Client, error) {
	c := syncsvc.Client{E2EE: r.Header.Get(e2eeHeader) == "1"}
	if v := r.Header.Values(epochHeader); len(v) > 0 {
		if len(v) != 1 {
			return c, apierr.BadRequest(epochHeader + " must be sent once")
		}
		st, err := syncsvc.ParseClientState(v[0])
		if err != nil {
			return c, apierr.BadRequest(err.Error())
		}
		c.State = st
	}
	return c, nil
}

// plaintextOnly answers 409 e2ee_account for an encrypted account: the server cannot read its library.
func (s *Server) plaintextOnly(h principalHandler) principalHandler {
	return func(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
		mode, _, err := s.e2ee.Account(r.Context(), p.UserID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if mode != e2eesvc.None {
			writeAPIError(w, e2eesvc.ErrAccount())
			return
		}
		h(w, r, p)
	}
}

// socialWrite answers 403 e2ee_social_disabled to a blinded account while the instance turned
// social features off for blinded accounts.
func (s *Server) socialWrite(h principalHandler) principalHandler {
	return func(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
		blocked, err := s.e2ee.SocialBlocked(r.Context(), p.UserID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if blocked {
			writeAPIError(w, e2eesvc.ErrSocialDisabled())
			return
		}
		h(w, r, p)
	}
}

func etag(version int) string { return `"` + strconv.Itoa(version) + `"` }

func (s *Server) handleE2EEGet(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	st, err := s.e2ee.Get(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if st.KeyringVersion > 0 {
		w.Header().Set("ETag", etag(st.KeyringVersion))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, st)
}

const maxKeyringRequest = 32 << 10

func (s *Server) handlePutKeyring(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeyringRequest))
	if err != nil {
		s.fail(w, r, apierr.New(http.StatusRequestEntityTooLarge, "payload_too_large", "request body is too large"))
		return
	}
	v, err := s.e2ee.PutKeyring(r.Context(), p, r.Header.Get("If-Match"), body)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(v))
	writeJSON(w, http.StatusOK, map[string]int{"keyringVersion": v})
}

func (s *Server) handleStartTransition(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in e2eesvc.StartRequest
	if err := s.decodeJSON(w, r, maxKeyringRequest, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	t, created, err := s.e2ee.StartTransition(r.Context(), p, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, t)
}

func (s *Server) handleGetTransition(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "transitionId", "transition")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	t, err := s.e2ee.GetTransition(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleTransitionSource(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "transitionId", "transition")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ok, wait := s.pushLimiter.Allow(p.UserID.String()); !ok {
		writeAPIError(w, tooMany(wait))
		return
	}
	q := r.URL.Query()
	var after int64
	if v := q.Get("after"); v != "" {
		if after, err = strconv.ParseInt(v, 10, 64); err != nil || after < 0 {
			s.fail(w, r, apierr.BadRequest("after must be a non-negative integer"))
			return
		}
	}
	limit := syncsvc.MaxChangesLimit
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
			s.fail(w, r, apierr.BadRequest("limit must be a positive integer"))
			return
		}
	}
	pending := true
	if v := q.Get("pending"); v != "" {
		if pending, err = strconv.ParseBool(v); err != nil || (v != "true" && v != "false") {
			s.fail(w, r, apierr.BadRequest("pending must be true or false"))
			return
		}
	}
	page, err := s.e2ee.TransitionSource(r.Context(), p, id, after, limit, pending)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleStageRecords(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "transitionId", "transition")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ok, wait := s.pushLimiter.Allow(p.UserID.String()); !ok {
		writeAPIError(w, tooMany(wait))
		return
	}
	var in syncsvc.StageRequest
	if err := s.decodeJSON(w, r, e2eesvc.MaxStageBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.e2ee.StageRecords(r.Context(), p, id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCommitTransition(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "transitionId", "transition")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in e2eesvc.CommitRequest
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.e2ee.CommitTransition(r.Context(), p, id, in)
	s.writeResult(w, r, res, err)
}

func (s *Server) handleAbortTransition(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "transitionId", "transition")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.e2ee.AbortTransition(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Confirm   string `json:"confirm"`
		FromEpoch *int   `json:"fromEpoch"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.e2ee.Reset(r.Context(), p, in.Confirm, in.FromEpoch)
	s.writeResult(w, r, res, err)
}

func (s *Server) writeResult(w http.ResponseWriter, r *http.Request, res *e2eesvc.Result, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.KeyringVersion > 0 {
		w.Header().Set("ETag", etag(res.KeyringVersion))
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCreateHandoff(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		PublicKey string `json:"publicKey"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.e2ee.CreateHandoff(r.Context(), p, in.PublicKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListHandoffs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.e2ee.ListHandoffs(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"handoffs": list})
}

func (s *Server) handleDeliverHandoff(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "handoffId", "hand-off request")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in struct {
		Sealed string `json:"sealed"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.e2ee.DeliverHandoff(r.Context(), p, id, in.Sealed); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePollHandoff(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := pathUUID(r, "handoffId", "hand-off request")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.e2ee.PollHandoff(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDisclose(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		Work json.RawMessage `json:"work"`
	}
	if err := s.decodeJSON(w, r, maxSmallBody, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var work syncsvc.Work
	if len(in.Work) == 0 || json.Unmarshal(in.Work, &work) != nil {
		s.fail(w, r, apierr.Validation("work must be a work descriptor"))
		return
	}
	hash, err := s.e2ee.Disclose(r.Context(), p, work)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"hash": hash})
}

func (s *Server) handleListDisclosures(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.e2ee.Disclosures(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []e2eesvc.Disclosure{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"disclosures": list})
}

func (s *Server) handleRevokeDisclosure(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	hash := r.PathValue("hash")
	if len(hash) != 64 {
		s.fail(w, r, apierr.NotFound("no such disclosure"))
		return
	}
	if err := s.e2ee.Revoke(r.Context(), p.UserID, hash); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
