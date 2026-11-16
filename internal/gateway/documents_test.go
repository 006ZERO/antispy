package gateway

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/document"
	"github.com/gju-team/antispy/internal/policy"
)

func uploadRequest(t *testing.T, name string, data []byte) *http.Request {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	p, err := w.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	p.Write(data)
	w.Close()
	r := httptest.NewRequest("POST", "/api/documents/extract", &b)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}

func TestDocumentExtractionThenProtectedChat(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, format := range []string{"txt", "docx"} {
			handler, cloud, local := setup(t)
			text := "اتصل على ٠٧٩١٢٣٤٥٦٧ بخصوص الرقم الوطني ٩٨٦١٠١٢٣٤٥. Email: customer@example.com"
			data := []byte(text)
			if format == "docx" {
				var b bytes.Buffer
				z := zip.NewWriter(&b)
				f, _ := z.Create("word/document.xml")
				io.WriteString(f, `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>`+text+`</w:t></w:r></w:p></w:body></w:document>`)
				z.Close()
				data = b.Bytes()
			}
			r := uploadRequest(t, "secret-filename."+format, data)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			var extracted struct{ Text string }
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &extracted) != nil || extracted.Text != text {
				t.Fatalf("extraction: %d %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get(deliveryHeader) != deliveryNotSent {
				t.Fatal("extraction must not be cached or claim delivery")
			}
			if _, n := cloud.seen(); n != 0 {
				t.Fatal("extraction called cloud")
			}
			if _, n := local.seen(); n != 0 {
				t.Fatal("extraction called local model")
			}
			result := post(handler, "Summarize this document.\n\nDocument text:\n"+extracted.Text, stream)
			if result.Code != 200 || result.Header().Get("X-Antispy-Action") != "REDACT" {
				t.Fatalf("chat: %d %s", result.Code, result.Body.String())
			}
			captured, count := cloud.seen()
			if count != 1 || strings.Contains(captured, "secret-filename") {
				t.Fatal("unexpected upstream request")
			}
			for _, sensitive := range []string{"٠٧٩١٢٣٤٥٦٧", "٩٨٦١٠١٢٣٤٥", "customer@example.com"} {
				if strings.Contains(captured, sensitive) {
					t.Fatalf("unredacted upload value reached cloud: %s", sensitive)
				}
			}
			for _, token := range []string{"[PHONE_1]", "[JO_NATIONAL_ID_1]", "[EMAIL_1]"} {
				if !strings.Contains(captured, token) {
					t.Fatalf("missing %s", token)
				}
			}
			if !stream && !strings.Contains(reply(t, result), "customer@example.com") {
				t.Fatal("uploaded value not restored in answer")
			}
		}
	}
}

func TestUploadFailuresAndPolicyDoNotReachCloud(t *testing.T) {
	handler, cloud, local := setup(t)
	for _, tc := range []struct {
		name   string
		data   []byte
		status int
	}{
		{"bad.exe", []byte("hello"), 415},
		{"bad.docx", []byte("not a zip"), 422},
		{"large.txt", bytes.Repeat([]byte("x"), document.MaxFileBytes+1), 413},
		{"long.txt", bytes.Repeat([]byte("x"), document.MaxTextBytes+1), 413},
		{"binary.txt", []byte{0, 1}, 422},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, uploadRequest(t, tc.name, tc.data))
		if rec.Code != tc.status {
			t.Fatalf("%s: %d", tc.name, rec.Code)
		}
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("rejected upload called a model")
	}
	for _, tc := range []struct{ text, action string }{
		{"INTERNAL USE ONLY. Payroll: Employee A earns JOD 1450.", "ROUTE_LOCAL"},
		{"My API key is AKIAIOSFODNN7EXAMPLE", "BLOCK"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, uploadRequest(t, "record.txt", []byte(tc.text)))
		var extracted struct{ Text string }
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &extracted) != nil {
			t.Fatalf("extraction failed: %d", rec.Code)
		}
		result := post(handler, "Summarize this document.\n\nDocument text:\n"+extracted.Text, false)
		if result.Header().Get("X-Antispy-Action") != tc.action {
			t.Fatalf("want %s, got %v", tc.action, result.Header())
		}
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("rejected, local or blocked upload reached cloud")
	}
}

func TestUploadAccessAndRequestLimit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ClientToken, cfg.OperatorToken = "client-token", "operator-token"
	cfg.MaxRequestBytes = 512
	log, _ := audit.New("")
	h := New(cfg, log).Handler()
	for _, tc := range []struct {
		token        string
		size, status int
	}{
		{"", 10, 401}, {"client-token", 10, 401}, {"operator-token", 10, 200}, {"operator-token", 1024, 413},
	} {
		r := uploadRequest(t, "record.txt", bytes.Repeat([]byte("a"), tc.size))
		if tc.token != "" {
			r.SetBasicAuth("operator", tc.token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.status {
			t.Fatalf("want %d got %d", tc.status, rec.Code)
		}
	}
	if len(log.Recent(100)) != 0 {
		t.Fatal("extraction wrote an audit event")
	}
}

type heldUpload struct{ started, release chan struct{} }

func (h *heldUpload) Read([]byte) (int, error) { close(h.started); <-h.release; return 0, io.EOF }

func TestUploadSharesConcurrencyLimit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxInFlight = 1
	log, _ := audit.New("")
	h := New(cfg, log).Handler()
	held := &heldUpload{make(chan struct{}), make(chan struct{})}
	r := httptest.NewRequest("POST", "/api/documents/extract", held)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	done := make(chan struct{})
	go func() { defer close(done); h.ServeHTTP(httptest.NewRecorder(), r) }()
	<-held.started
	defer func() { close(held.release); <-done }()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, uploadRequest(t, "record.txt", []byte("hello")))
	if rec.Code != 429 {
		t.Fatalf("want 429, got %d", rec.Code)
	}
}

func TestUploadRejectsIncompleteAndMultipleParts(t *testing.T) {
	handler, cloud, local := setup(t)
	for _, multiple := range []bool{false, true} {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		p, _ := w.CreateFormFile("file", "record.txt")
		io.WriteString(p, "Phone: 0791234567")
		if multiple {
			p, _ = w.CreateFormFile("file", "second.txt")
			io.WriteString(p, "second file")
			w.Close()
		} // Otherwise omit the closing boundary, simulating an incomplete upload.
		r := httptest.NewRequest("POST", "/api/documents/extract", &b)
		r.Header.Set("Content-Type", w.FormDataContentType())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != 400 {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("malformed upload called cloud")
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("malformed upload called local model")
	}
}

func TestUploadedAssignmentIdentitiesRedacted(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, text := range []string{
			"Assignment 1\nStudent Name: Ahmad Khalil\nUniversity ID: 202412345\nWritten by Ahmad Khalil. Solve problem one.",
			"Assignment 1\nName: Ahmad Khalil                                             ID: 202412345\nWrite a shell command.",
			"واجب جامعي\nاسم الطالب: أحمد الخليل\nالرقم الجامعي: ٢٠٢٤١٢٣٤٥\nعمل أحمد الخليل",
		} {
			h, cloud, _ := setup(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, uploadRequest(t, "assignment.txt", []byte(text)))
			var extracted struct{ Text string }
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &extracted) != nil {
				t.Fatal("upload failed")
			}
			result := post(h, "Help with this assignment.\n"+extracted.Text, stream)
			if result.Code != 200 || result.Header().Get("X-Antispy-Action") != "REDACT" {
				t.Fatalf("unexpected result: %d %v", result.Code, result.Header())
			}
			captured, n := cloud.seen()
			if n != 1 || !strings.Contains(captured, "[PERSON_NAME_1]") || !strings.Contains(captured, "[STUDENT_ID_1]") {
				t.Fatal("missing academic placeholders")
			}
			for _, value := range []string{"Ahmad Khalil", "202412345", "أحمد الخليل", "٢٠٢٤١٢٣٤٥"} {
				if strings.Contains(captured, value) {
					t.Fatal("academic identity reached cloud")
				}
			}
		}
	}
}

func TestExplicitStudentFormBlockPolicy(t *testing.T) {
	for _, form := range []string{
		"طلب تحويل مسار الخطة الدراسية\nاسم الطالب (الرباعي):\nالرقم الجامعي:",
		"Student registration form\nStudent name: Dana Haddad\nStudent ID: 202412345",
	} {
		cloud, local := newMock("cloud"), newMock("local")
		t.Cleanup(func() { cloud.Close(); local.Close() })
		cfg := DefaultConfig()
		cfg.CloudBaseURL = cloud.URL + "/v1"
		cfg.LocalBaseURL = local.URL + "/v1"
		pol := policy.Default()
		pol.Rules = append(pol.Rules, policy.Rule{Types: []string{"STUDENT_RECORD"}, Action: policy.Block})
		cfg.Policy = &pol
		log, _ := audit.New("")
		h := New(cfg, log).Handler()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, uploadRequest(t, "student-form.txt", []byte(form)))
		if rec.Code != 400 || rec.Header().Get("X-Antispy-Action") != "BLOCK" || !strings.Contains(rec.Body.String(), "antispy_document_blocked") {
			t.Fatalf("expected upload block: %d %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "Dana Haddad") || strings.Contains(rec.Body.String(), "202412345") || strings.Contains(rec.Body.String(), `"text"`) {
			t.Fatal("blocked extraction returned private content")
		}
		for _, stream := range []bool{false, true} {
			result := post(h, "Fill this form with my information:\n"+form, stream)
			if result.Code != 400 || result.Header().Get("X-Antispy-Action") != "BLOCK" || result.Header().Get(deliveryHeader) != deliveryNotSent {
				t.Fatal("pasted form bypassed blocking")
			}
		}
		if _, n := cloud.seen(); n != 0 {
			t.Fatal("blocked form called cloud")
		}
		if _, n := local.seen(); n != 0 {
			t.Fatal("blocked form called local model")
		}
		events := httptest.NewRecorder()
		h.ServeHTTP(events, httptest.NewRequest("GET", "/api/events", nil))
		if strings.Contains(events.Body.String(), "Dana Haddad") || strings.Contains(events.Body.String(), "202412345") || strings.Contains(events.Body.String(), "student-form") {
			t.Fatal("private contents in audit")
		}
	}
}

func TestRegistrationFormsRedactUnderDefaultPolicy(t *testing.T) {
	for _, text := range []string{
		"Student registration form\nFull name: Dana Haddad\nUniversity ID: 202412345\nEmail: customer@example.com",
		"طلب تحويل مسار الخطة الدراسية\n\u202b\u202aDana Haddad\u202c\u202c                 \u202bاسم الطالب (الرباعي)\u202a:\u202c\u202c\n\u202b\u202a202412345\u202c\u202c                 \u202bالرقم الجامعي\u202a:\u202c\u202c",
	} {
		for _, stream := range []bool{false, true} {
			h, cloud, _ := setup(t)
			extraction := httptest.NewRecorder()
			h.ServeHTTP(extraction, uploadRequest(t, "registration.txt", []byte(text)))
			var extracted struct{ Text string }
			if extraction.Code != 200 || json.Unmarshal(extraction.Body.Bytes(), &extracted) != nil {
				t.Fatalf("default form upload blocked: %d", extraction.Code)
			}
			result := post(h, "Help complete this form.\n"+extracted.Text, stream)
			if result.Code != 200 || result.Header().Get("X-Antispy-Action") != "REDACT" {
				t.Fatalf("expected REDACT, got %d %v", result.Code, result.Header())
			}
			captured, count := cloud.seen()
			if count != 1 || strings.Contains(captured, "Dana Haddad") || strings.Contains(captured, "202412345") || strings.Contains(captured, "customer@example.com") {
				t.Fatal("personal data reached cloud")
			}
			for _, ph := range []string{"[PERSON_NAME_1]", "[STUDENT_ID_1]"} {
				if !strings.Contains(captured, ph) {
					t.Fatalf("missing %s", ph)
				}
			}
		}
	}
}
