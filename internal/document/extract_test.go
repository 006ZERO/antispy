package document

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
)

func wordFixture(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, content := range parts {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func wordXML(body string) string {
	return `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body + `</w:body></w:document>`
}

func TestTextAndDOCXExtraction(t *testing.T) {
	ctx := context.Background()
	want := "اتصل على ٠٧٩١٢٣٤٥٦٧\nEmail: customer@example.com"
	for _, name := range []string{"record.txt", "source.py", "record.CSV", "record.md", ".env"} {
		got, err := Extract(ctx, name, []byte("\ufeff"+want))
		if err != nil || got != want {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
	data := wordFixture(t, map[string]string{
		"word/document.xml":            wordXML(`<w:p><w:r><w:t>اتصل على ٠٧٩١٢٣٤٥٦٧</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Email: customer@example.com</w:t></w:r></w:p></w:tc></w:tr></w:tbl>`),
		"word/header1.xml":             wordXML(`<w:p><w:r><w:t>Header text</w:t></w:r></w:p>`),
		"word/footer1.xml":             wordXML(`<w:p><w:r><w:t>Footer text</w:t></w:r></w:p>`),
		"word/comments.xml":            wordXML(`<w:p><w:r><w:t>Comment text</w:t></w:r></w:p>`),
		"word/footnotes.xml":           wordXML(`<w:p><w:r><w:t>Footnote text</w:t></w:r></w:p>`),
		"word/endnotes.xml":            wordXML(`<w:p><w:r><w:t>Endnote text</w:t></w:r></w:p>`),
		"word/_rels/document.xml.rels": "https://example.invalid/never-fetch-this",
	})
	got, err := Extract(ctx, "record.docx", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"٠٧٩١٢٣٤٥٦٧", "customer@example.com", "Header text", "Footer text", "Comment text", "Footnote text", "Endnote text"} {
		if !strings.Contains(got, expected) {
			t.Fatalf("missing %q in %q", expected, got)
		}
	}
	if strings.Contains(got, "never-fetch") {
		t.Fatal("relationship metadata must not become model input")
	}
}

func TestRejectUnsupportedInvalidAndOversizedDocuments(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{
		{"old.doc", []byte("text"), ErrUnsupported},
		{"image.png", []byte("text"), ErrUnsupported},
		{"binary.txt", []byte{0, 1, 2}, ErrInvalid},
		{"latin1.txt", []byte{0xff}, ErrInvalid},
		{"blank.txt", []byte(" \n\t"), ErrEmpty},
		{"large.txt", bytes.Repeat([]byte("x"), MaxFileBytes+1), ErrFileSize},
		{"long.txt", bytes.Repeat([]byte("x"), MaxTextBytes+1), ErrTextSize},
		{"bad.pdf", []byte("not a pdf"), ErrInvalid},
		{"bad.docx", []byte("not a zip"), ErrInvalid},
		{"empty.docx", wordFixture(t, map[string]string{"word/document.xml": wordXML("")}), ErrEmpty},
		{"broken.docx", wordFixture(t, map[string]string{"word/document.xml": wordXML("<w:t>broken")}), ErrInvalid},
		{"bomb.docx", wordFixture(t, map[string]string{"word/document.xml": strings.Repeat(" ", maxXMLBytes+1)}), ErrTextSize},
		{"long.docx", wordFixture(t, map[string]string{"word/document.xml": wordXML("<w:t>" + strings.Repeat("x", MaxTextBytes+1) + "</w:t>")}), ErrTextSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Extract(context.Background(), tc.name, tc.data)
			if err != tc.want || got != "" {
				t.Fatalf("got %q, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// A tiny real PDF with a text layer; generated in memory to keep tests portable.
func pdfFixture(text string) []byte {
	stream := "BT /F1 12 Tf 30 120 Td (" + text + ") Tj ET"
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 160] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream),
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	for i, obj := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return b.Bytes()
}

func TestPDFExtraction(t *testing.T) {
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("install Poppler to exercise real PDF extraction")
	}
	want := "Phone: 0791234567 Email: customer@example.com"
	got, err := Extract(context.Background(), "record.pdf", pdfFixture(want))
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := Extract(context.Background(), "blank.pdf", pdfFixture("")); err != ErrEmpty {
		t.Fatalf("blank PDF: %v", err)
	}
	if _, err := Extract(context.Background(), "broken.pdf", []byte("%PDF-1.4\ngarbage")); err != ErrInvalid {
		t.Fatalf("malformed PDF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Extract(ctx, "record.pdf", pdfFixture(want)); err != ErrTimeout {
		t.Fatalf("canceled extraction: %v", err)
	}
}

func TestMissingPDFExtractor(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := Extract(context.Background(), "record.pdf", pdfFixture("text")); err != ErrPDFMissing {
		t.Fatalf("missing extractor: %v", err)
	}
}

func TestExtractionOutputCannotBypassLimit(t *testing.T) {
	var out limitedText
	// Match exec's pipe-copy path, including io.Copy's optional ReaderFrom path.
	source := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", MaxTextBytes+1))}
	_, err := io.Copy(&out, source)
	if err != ErrTextSize || !out.exceeded || len(out.String()) > MaxTextBytes {
		t.Fatalf("output limit was bypassed: bytes=%d err=%v", len(out.String()), err)
	}
}
