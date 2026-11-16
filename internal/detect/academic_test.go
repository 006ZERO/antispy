package detect

import "testing"

func TestAcademicCoverPages(t *testing.T) {
	for _, tc := range []struct{ text, name, id string }{
		{"Assignment 1\nStudent Name: Ahmad Khalil\nUniversity ID: 202412345\nCourse: Physics", "Ahmad Khalil", "202412345"},
		{"Name:\nRana Al-Najjar\nStudent ID:\nS2024-12345", "Rana Al-Najjar", "S2024-12345"},
		{"اسم الطالب: أحمد الخليل\nالرقم الجامعي: ٢٠٢٤١٢٣٤٥", "أحمد الخليل", "٢٠٢٤١٢٣٤٥"},
		{"اسم الطالبة:\nرنا النجار\nرقم الطالبة:\n۲۰۲۴۱۲۳۴۵", "رنا النجار", "۲۰۲۴۱۲۳۴۵"},
		{"Name: Ahmad Khalil   Student ID: 202412345", "Ahmad Khalil", "202412345"},
		{"German Jordanian University\nOperating Systems Lab\nAssignment 1\nName: Dana Haddad                                             ID: 20241234567\nWrite the command that does the following task:", "Dana Haddad", "20241234567"},
		{"Assignment 1\nName: Dana Haddad ID: 20241234567", "Dana Haddad", "20241234567"},
	} {
		fs := New().Scan(tc.text)
		foundName, foundID := false, false
		for _, f := range fs {
			if f.Type == TypePerson && f.Value == tc.name {
				foundName = true
			}
			if f.Type == TypeStudentID && f.Value == tc.id {
				foundID = true
			}
			if f.Value != tc.text[f.Start:f.End] {
				t.Fatal("invalid original span")
			}
		}
		if !foundName || !foundID {
			t.Errorf("missing academic identity in %q: %+v", tc.text, fs)
		}
	}
}

func TestAcademicFalsePositiveGuards(t *testing.T) {
	for _, text := range []string{"Explain how student ID validation works.", "University ID: example", "Course: Physics\nAssignment number: 123456", "Name: [your name]\nStudent ID: ______", "Name: Student ID: 202412345"} {
		for _, f := range New().Scan(text) {
			if f.Type == TypePerson || f.Type == TypeStudentID && text != "Name: Student ID: 202412345" {
				t.Errorf("unexpected finding in %q: %+v", text, f)
			}
		}
	}
}

func TestRegistrationTableIdentityValues(t *testing.T) {
	for _, text := range []string{
		"طلب تحويل مسار الخطة الدراسية\nاسم الطالب (الرباعي): أحمد الخليل\nالرقم الجامعي: ٢٠٢٤١٢٣٤٥",
		"طلب تحويل مسار الخطة الدراسية\n\u202b\u202aDana Haddad\u202c\u202c                  \u202bاسم الطالب (الرباعي)\u202a:\u202c\u202c\n\u202b\u202a202412345\u202c\u202c                    \u202bالرقم الجامعي\u202a:\u202c\u202c",
		"Student registration form\nDana Haddad                 Student name:\n202412345                  University ID:",
	} {
		found := map[string]bool{}
		for _, f := range New().Scan(text) {
			found[f.Type] = true
			if !f.Flag && f.Value != text[f.Start:f.End] {
				t.Fatal("span mapping failed")
			}
		}
		if !found[TypePerson] || !found[TypeStudentID] {
			t.Errorf("missed table identities: %v", found)
		}
	}
}
