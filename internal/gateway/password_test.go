package gateway

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasswordRedactsInCloudRequestAndRestoresReply(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, tc := range []struct{ input, value string }{
			{"My password is Tiny42!", "Tiny42!"},
			{"password: 1234", "1234"},
			{`password = "two secret words"`, "two secret words"},
			{"كلمة المرور: سري١٢٣", "سري١٢٣"},
		} {
			h, cloud, local := setup(t)
			rec := post(h, tc.input, stream)
			if rec.Code != 200 || rec.Header().Get("X-Antispy-Action") != "REDACT" {
				t.Fatalf("password did not redact: %d %v", rec.Code, rec.Header())
			}
			captured, n := cloud.seen()
			if n != 1 || strings.Contains(captured, tc.value) || !strings.Contains(captured, "[PASSWORD_1]") {
				t.Fatal("password leaked or placeholder missing")
			}
			answer := ""
			if stream {
				answer = sseText(t, rec.Body.String())
			} else {
				answer = reply(t, rec)
			}
			if !strings.Contains(answer, tc.value) {
				t.Fatal("password placeholder did not restore")
			}
			if _, n := local.seen(); n != 0 {
				t.Fatal("password unexpectedly routed local")
			}
			audit := httptest.NewRecorder()
			h.ServeHTTP(audit, httptest.NewRequest("GET", "/api/events", nil))
			if strings.Contains(audit.Body.String(), tc.value) {
				t.Fatal("password retained in audit")
			}
		}
	}
}
