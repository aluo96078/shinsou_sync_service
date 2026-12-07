package httpapi_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
	"github.com/aluo96078/shinsou_sync_service/internal/syncsvc"
)

// Client side of the staged transition (docs/spec/e2ee.md section 10.3) for the tests: it plays
// the role of the App, converting every source record into its staged form with real field
// envelopes.

const transitionsPath = "/api/v1/me/e2ee/transitions"

// tProgress and tView are the transition object of the API.
type tProgress struct {
	SourceRecords  int   `json:"sourceRecords"`
	Staged         int   `json:"staged"`
	Omitted        int   `json:"omitted"`
	OmittedFields  int   `json:"omittedFields"`
	Pending        int   `json:"pending"`
	StagedBytes    int64 `json:"stagedBytes"`
	MaxStagedBytes int64 `json:"maxStagedBytes"`
}

type tView struct {
	ID         string            `json:"id"`
	State      string            `json:"state"`
	From       string            `json:"from"`
	To         string            `json:"to"`
	FromEpoch  int               `json:"fromEpoch"`
	Epoch      int               `json:"epoch"`
	DeviceID   string            `json:"deviceId"`
	DeviceName string            `json:"deviceName"`
	CreatedAt  int64             `json:"createdAt"`
	ExpiresAt  int64             `json:"expiresAt"`
	ClosedAt   *int64            `json:"closedAt"`
	Progress   *tProgress        `json:"progress"`
	Result     *transitionResult `json:"result"`
}

type tSource struct {
	Records   []syncsvc.SyncRecord `json:"records"`
	NextAfter int64                `json:"nextAfter"`
	HasMore   bool                 `json:"hasMore"`
}

type tStageResp struct {
	Results []struct {
		Kind      string `json:"kind"`
		SourceKey string `json:"sourceKey"`
		Result    string `json:"result"`
	} `json:"results"`
	Progress tProgress `json:"progress"`
}

func (r tStageResp) outcomes() []string {
	out := make([]string, len(r.Results))
	for i, x := range r.Results {
		out[i] = x.Result
	}
	return out
}

func newTransitionID() string { return newBatchID() }

// startBody is the body of POST /me/e2ee/transitions.
func startBody(id, to string, fromEpoch int, k *keys) map[string]any {
	b := map[string]any{"id": id, "to": to, "fromEpoch": fromEpoch}
	if k != nil {
		b["keyring"] = k.keyring()
	} else {
		b["keyring"] = nil
	}
	return b
}

// startT starts a transition and expects 201.
func (e *env) startT(s session, id, to string, fromEpoch int, k *keys) tView {
	e.t.Helper()
	return expect[tView](e, 201, "POST", transitionsPath, s.AccessToken, startBody(id, to, fromEpoch, k))
}

func (e *env) getT(s session, id string) tView {
	e.t.Helper()
	return expect[tView](e, 200, "GET", transitionsPath+"/"+id, s.AccessToken, nil)
}

func (e *env) source(s session, id string, after int64, limit int, pending bool) tSource {
	e.t.Helper()
	q := url.Values{"after": {fmt.Sprint(after)}, "limit": {fmt.Sprint(limit)}, "pending": {fmt.Sprint(pending)}}
	return expect[tSource](e, 200, "GET", transitionsPath+"/"+id+"/source?"+q.Encode(), s.AccessToken, nil)
}

func (e *env) stage(s session, id string, works []syncsvc.Work, recs ...syncsvc.StagedRecord) tStageResp {
	e.t.Helper()
	return expect[tStageResp](e, 200, "POST", transitionsPath+"/"+id+"/records", s.AccessToken,
		syncsvc.StageRequest{Works: works, Records: recs})
}

func (e *env) commit(s session, id string, omitted, omittedFields int) transitionResult {
	e.t.Helper()
	return expect[transitionResult](e, 200, "POST", transitionsPath+"/"+id+"/commit", s.AccessToken,
		map[string]any{"omitted": omitted, "omittedFields": omittedFields})
}

// identPlain is the plaintext of an ident field (docs/spec/e2ee.md section 4.1).
type identPlain struct {
	V            int           `json:"v"`
	Key          string        `json:"key"`
	Work         *syncsvc.Work `json:"work"`
	UnitRemoteID *string       `json:"unitRemoteId"`
}

// stagedFrom builds the staged record of one source record the way a correct client does. from is
// the key material of the source epoch (nil for a plaintext source), to the one of the target
// epoch (nil for none). omit reports the cases a client cannot convert (a blinded tombstone
// without ident); works are the descriptors the record needs when it leaves blinded mode.
func stagedFrom(t *testing.T, userID string, src syncsvc.SyncRecord, from, to *keys) (rec syncsvc.StagedRecord, works []syncsvc.Work) {
	t.Helper()
	fromBlinded, toBlinded := from != nil && from.mode == "e2ee_blinded", to != nil && to.mode == "e2ee_blinded"
	rec.Source = syncsvc.StagedSource{Kind: src.Kind, Key: src.Key, Seq: src.Seq}

	std, work, unit := src.Key, src.Work, src.UnitRemoteID
	var ident *identPlain
	if fromBlinded {
		raw, ok := src.Fields[ident0]
		if !ok {
			rec.Omit = true
			return rec, nil
		}
		var env string
		_ = json.Unmarshal(raw, &env)
		pt, err := e2ee.OpenField(from.field, from.epoch, userID, src.Kind, src.Key, ident0, src.Clocks[ident0], env)
		if err != nil {
			t.Fatalf("source ident does not open: %v", err)
		}
		ident = &identPlain{}
		if err := json.Unmarshal(pt, ident); err != nil {
			t.Fatal(err)
		}
		std, work = ident.Key, ident.Work
		if ident.UnitRemoteID != nil {
			unit = *ident.UnitRemoteID
		}
	}
	rec.Key = std
	if toBlinded {
		var err error
		if rec.Key, err = e2ee.BlindKey(to.index, src.Kind, std); err != nil {
			t.Fatal(err)
		}
	}
	rec.Fields, rec.Clocks = map[string]json.RawMessage{}, map[string]string{}
	for name, raw := range src.Fields {
		if fromBlinded && name == ident0 {
			continue
		}
		pt := []byte(raw)
		if from != nil {
			var env string
			_ = json.Unmarshal(raw, &env)
			var err error
			if pt, err = e2ee.OpenField(from.field, from.epoch, userID, src.Kind, src.Key, name, src.Clocks[name], env); err != nil {
				t.Fatalf("source field %s does not open: %v", name, err)
			}
		}
		rec.Clocks[name] = src.Clocks[name]
		if to == nil {
			rec.Fields[name] = json.RawMessage(pt)
			continue
		}
		env, err := e2ee.SealField(to.field, to.epoch, userID, src.Kind, rec.Key, name, src.Clocks[name], pt)
		if err != nil {
			t.Fatal(err)
		}
		rec.Fields[name], _ = json.Marshal(env)
	}
	if src.Deleted != nil {
		v := src.Deleted.Value
		rec.Deleted = &syncsvc.PushDeleted{Value: &v, Clock: src.Deleted.Clock}
	}
	rec.Cleared = src.Cleared
	live := src.Deleted == nil || !src.Deleted.Value
	if toBlinded && (live || ident != nil) {
		id := ident
		if id == nil {
			id = &identPlain{V: 1, Key: std, Work: work, UnitRemoteID: nil}
			if src.UnitRemoteID != "" {
				id.UnitRemoteID = ptr(src.UnitRemoteID)
			}
		}
		clk := clock(nowMs()+1000, 0, "tdev")
		if fromBlinded {
			clk = src.Clocks[ident0] // carried over with its own clock
		}
		pt, _ := json.Marshal(id)
		env, err := e2ee.SealField(to.field, to.epoch, userID, src.Kind, rec.Key, ident0, clk, pt)
		if err != nil {
			t.Fatal(err)
		}
		rec.Fields[ident0], _ = json.Marshal(env)
		rec.Clocks[ident0] = clk
	}
	if fromBlinded && !toBlinded {
		// Leaving blinded mode: the record keeps its work.
		if src.Kind == "unit" {
			if work != nil {
				rec.Work = work.Hash
			}
			rec.UnitRemoteID = ptr(unit)
		}
		if work != nil {
			works = append(works, *work)
		}
	}
	return rec, works
}

const ident0 = "ident"

// runTransition does the whole flow as one device: start, stage every source record, commit. It
// returns the new keys (nil for none), the transition id and how many records it had to omit.
func (e *env) runTransition(s session, to string, fromEpoch int, from *keys) (k *keys, id string, omitted int) {
	e.t.Helper()
	if to != "none" {
		k = newKeys(e.t, s.User.ID, fromEpoch+1, to)
	}
	id = newTransitionID()
	e.startT(s, id, to, fromEpoch, k)
	var after int64
	for {
		page := e.source(s, id, after, 500, true)
		recs := make([]syncsvc.StagedRecord, 0, len(page.Records))
		var works []syncsvc.Work
		seen := map[string]bool{}
		for _, r := range page.Records {
			rec, ws := stagedFrom(e.t, s.User.ID, r, from, k)
			if rec.Omit {
				omitted++
			}
			recs = append(recs, rec)
			for _, w := range ws {
				if !seen[w.Hash] {
					seen[w.Hash] = true
					works = append(works, w)
				}
			}
		}
		if len(recs) > 0 {
			resp := e.stage(s, id, works, recs...)
			for i, r := range resp.Results {
				if r.Result != "staged" && r.Result != "omitted" {
					e.t.Fatalf("staging %s %s: %s (%+v)", r.Kind, r.SourceKey, r.Result, recs[i].Source)
				}
			}
		}
		if !page.HasMore {
			break
		}
		after = page.NextAfter
	}
	e.commit(s, id, omitted, 0)
	return k, id, omitted
}

// transition is runTransition for the tests that only need the account switched.
func (e *env) transition(s session, to string, fromEpoch int, from *keys) *keys {
	e.t.Helper()
	k, _, omitted := e.runTransition(s, to, fromEpoch, from)
	if omitted != 0 {
		e.t.Fatalf("%d records were omitted", omitted)
	}
	return k
}
