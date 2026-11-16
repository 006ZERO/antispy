package detect

import "testing"

func TestLabeledPasswords(t *testing.T) {
	for _, tc := range []struct{ input, value string }{
		{"My password is Tiny42!", "Tiny42!"},
		{"password: 1234", "1234"},
		{"db_password = hunter2hunter", "hunter2hunter"},
		{`password = "two secret words"`, "two secret words"},
		{"كلمة المرور هي سري١٢٣", "سري١٢٣"},
		{"كلمة السر: ١٢٣٤", "١٢٣٤"},
		{"باسورد = short", "short"},
	} {
		found := false
		for _, f := range New().Scan(tc.input) {
			if f.Type == TypePassword && f.Value == tc.value && tc.input[f.Start:f.End] == tc.value {
				found = true
			}
		}
		if !found {
			t.Errorf("password missed in %q", tc.input)
		}
	}
	for _, text := range []string{"password: [PASSWORD_1]", "password = os.Getenv(\"DB_PASSWORD\")", "What is a strong password?"} {
		for _, f := range New().Scan(text) {
			if f.Type == TypePassword {
				t.Errorf("unexpected finding in %q", text)
			}
		}
	}
}
