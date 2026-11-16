package gateway

import (
	"strings"
	"testing"
)

func TestCustomerNameAndPasswordShareProtectedRequest(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, input := range []string{
			"my password is [PASSWORD_1] and customer account name is omar",
			"my password is Tiny42! and customer account name is omar",
		} {
			h, cloud, _ := setup(t)
			r := post(h, input, stream)
			if r.Code != 200 || r.Header().Get("X-Antispy-Action") != "REDACT" {
				t.Fatalf("wrong result: %d %v", r.Code, r.Header())
			}
			captured, n := cloud.seen()
			if n != 1 || strings.Contains(captured, "omar") || strings.Contains(captured, "Tiny42!") || !strings.Contains(captured, "[PERSON_NAME_1]") {
				t.Fatal("private value reached cloud or missing name placeholder")
			}
			if strings.Contains(input, "Tiny42!") && !strings.Contains(captured, "[PASSWORD_1]") {
				t.Fatal("password not masked")
			}
			answer := ""
			if stream {
				answer = sseText(t, r.Body.String())
			} else {
				answer = reply(t, r)
			}
			if answer != "cloud: "+input {
				t.Fatal("values not restored exactly")
			}
		}
	}
}
