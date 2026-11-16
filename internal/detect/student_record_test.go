package detect

import "testing"

func TestStudentRecordForms(t *testing.T) {
	for _, text := range []string{
		"طلب تحويل مسار الخطة الدراسية – قسم هندسة الحاسوب\nاسم الطالب (الرباعي):\nالرقم الجامعي:\nتوقيع الطالب:",
		"\u202bطلب تحويل مسار الخطة الدراسية\u202c\n\u202bاسم الطالب (الرباعي)\u202a:\u202c\n\u202bالرقم الجامعي\u202a:\u202c",
		"Student registration form\nStudent name: Dana Haddad\nStudent ID: 202412345",
		"Study Plan Track Change Form\nName: Dana Haddad\nID: 202412345",
		"Change of track form\nFull name:\nUniversity ID:",
	} {
		found := false
		for _, f := range New().Scan(text) {
			if f.Type == TypeStudentRecord && f.Flag {
				found = true
			}
		}
		if !found {
			t.Errorf("missed form %q", text)
		}
	}
	for _, text := range []string{
		"How do I fill a student registration form?",
		"What is a study plan track change form?",
		"Assignment 1\nName: Dana Haddad\nID: 202412345",
		"Explain how registration works at university.",
	} {
		for _, f := range New().Scan(text) {
			if f.Type == TypeStudentRecord {
				t.Errorf("false positive: %q", text)
			}
		}
	}
}
