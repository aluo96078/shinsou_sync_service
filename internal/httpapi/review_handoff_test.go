package httpapi_test

import (
	"testing"

	"github.com/aluo96078/shinsou_sync_service/internal/e2ee"
)

// A hand-off request belongs to the device that created it: no other session of the account can
// take its sealed key (and so block the hand-off), and it cannot answer itself.
func TestHandoffBoundToCreatingDevice(t *testing.T) {
	e := newEnv(t)
	phone := e.register("alice")
	laptop := e.login("alice", "correct horse", "laptop")
	tablet := e.login("alice", "correct horse", "tablet")
	k := e.enable(phone, "e2ee", 0)
	npk, nsk := genX25519(t)

	created := expect[struct {
		ID string `json:"id"`
	}](e, 201, "POST", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, map[string]any{"publicKey": e2ee.B64u(npk)})
	path := "/api/v1/me/e2ee/handoffs/" + created.ID
	type listResp struct {
		Handoffs []struct {
			ID string `json:"id"`
		} `json:"handoffs"`
	}
	sealed, err := e2ee.SealHandoff(phone.User.ID, 1, k.amk, npk)
	if err != nil {
		t.Fatal(err)
	}

	// The creator does not see its own request and cannot answer it; other devices do and can.
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", laptop.AccessToken, nil); len(l.Handoffs) != 0 {
		t.Fatalf("the creator lists its own request: %+v", l)
	}
	e.expectErr(404, "not_found", "POST", path+"/deliver", laptop.AccessToken, map[string]any{"sealed": sealed})
	if l := expect[listResp](e, 200, "GET", "/api/v1/me/e2ee/handoffs", tablet.AccessToken, nil); len(l.Handoffs) != 1 {
		t.Fatalf("another device does not see it: %+v", l)
	}

	// Another session of the account polls: it learns nothing and takes nothing, before or after delivery.
	if p := expect[map[string]any](e, 200, "GET", path, tablet.AccessToken, nil); p["status"] != "expired" || p["sealed"] != nil {
		t.Fatalf("foreign poll before delivery = %v", p)
	}
	expect[any](e, 204, "POST", path+"/deliver", phone.AccessToken, map[string]any{"sealed": sealed})
	if p := expect[map[string]any](e, 200, "GET", path, tablet.AccessToken, nil); p["status"] != "expired" || p["sealed"] != nil {
		t.Fatalf("foreign poll after delivery = %v", p)
	}
	if p := expect[map[string]any](e, 200, "GET", path, phone.AccessToken, nil); p["status"] != "expired" || p["sealed"] != nil {
		t.Fatalf("the answering device polled the sealed key = %v", p)
	}
	// The creator still gets it, once.
	got := expect[struct {
		Status string `json:"status"`
		Sealed string `json:"sealed"`
	}](e, 200, "GET", path, laptop.AccessToken, nil)
	if got.Status != "delivered" || got.Sealed != sealed {
		t.Fatalf("creator poll = %+v", got)
	}
	if _, _, _, err := e2ee.OpenHandoff(got.Sealed, npk, nsk); err != nil {
		t.Fatal(err)
	}
	if p := expect[map[string]any](e, 200, "GET", path, laptop.AccessToken, nil); p["status"] != "expired" {
		t.Fatalf("second poll = %v", p)
	}
}
