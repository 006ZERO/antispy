package detect

import "testing"

func TestExplicitCustomerNamesInProse(t *testing.T) {
	for _, tc := range []struct{ input, name string }{
		{"my password is [PASSWORD_1] and customer account name is omar", "omar"},
		{"Customer name: Dana Haddad and phone: 0791234567", "Dana Haddad"},
		{"The client name is Sara O'Neill.", "Sara O'Neill"},
		{"Account holder name = Dana Haddad", "Dana Haddad"},
		{"my name is Dana Haddad, please help.", "Dana Haddad"},
		{"اسم العميل هو عمر النجار وكلمة المرور: 1234", "عمر النجار"},
		{"اسم العميل: عمر النجار، رقم الهاتف: 0791234567", "عمر النجار"},
	} {
		found := false
		for _, f := range New().Scan(tc.input) {
			if f.Type == TypePerson && f.Value == tc.name {
				found = true
			}
		}
		if !found {
			t.Errorf("missed %q in %q", tc.name, tc.input)
		}
	}
	for _, text := range []string{"What does customer account name mean?", "Customer name is unknown", "Customer name is not available"} {
		for _, f := range New().Scan(text) {
			if f.Type == TypePerson {
				t.Errorf("false positive in %q", text)
			}
		}
	}
}
