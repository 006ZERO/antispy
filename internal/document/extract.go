// Package document extracts reviewable text without sending files to a model.
package document

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxFileBytes = 2 << 20
	MaxTextBytes = 256 << 10
	maxXMLBytes  = 8 << 20
)

var (
	ErrUnsupported = errors.New("Choose a PDF, DOCX, or UTF-8 text/code file. Legacy DOC files are not supported.")
	ErrFileSize    = errors.New("Choose a file no larger than 2 MiB.")
	ErrTextSize    = errors.New("Extracted text exceeds 256 KiB. Split the document before attaching it.")
	ErrInvalid     = errors.New("Could not read this document. Export it as UTF-8 text and try again.")
	ErrEmpty       = errors.New("No readable text found. Scanned PDFs and images need OCR before uploading.")
	ErrPDFMissing  = errors.New("PDF support needs Poppler (pdftotext) installed on the Anti-Spy server. DOCX and text files work without it.")
	ErrTimeout     = errors.New("Document extraction timed out. Try a smaller file or export it as text.")
)

// Extract does not execute document code, resolve links, or store the input.
// Only the returned text is eligible to be submitted through the chat gateway.
func Extract(ctx context.Context, name string, data []byte) (string, error) {
	if len(data) > MaxFileBytes {
		return "", ErrFileSize
	}
	var text string
	var err error
	switch strings.ToLower(filepath.Ext(name)) {
	case ".pdf":
		text, err = pdfText(ctx, data)
	case ".docx":
		text, err = docxText(ctx, data)
	case ".txt", ".md", ".csv", ".json", ".log", ".py", ".js", ".ts", ".tsx", ".jsx",
		".go", ".java", ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".rs", ".sh",
		".sql", ".yaml", ".yml", ".html", ".css", ".xml", ".toml", ".ini", ".env":
		text = string(data)
	default:
		return "", ErrUnsupported
	}
	if err != nil {
		return "", err
	}
	if len(text) > MaxTextBytes {
		return "", ErrTextSize
	}
	if !utf8.ValidString(text) {
		return "", ErrInvalid
	}
	for _, r := range text {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' && r != '\f' {
			return "", ErrInvalid
		}
	}
	text = strings.TrimSpace(strings.TrimPrefix(strings.ReplaceAll(text, "\f", "\n"), "\ufeff"))
	if text == "" {
		return "", ErrEmpty
	}
	return text, nil
}

type limitedText struct {
	buffer   bytes.Buffer
	exceeded bool
}

func (b *limitedText) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > MaxTextBytes {
		b.exceeded = true
		return 0, ErrTextSize
	}
	return b.buffer.Write(p)
}

func (b *limitedText) String() string { return b.buffer.String() }

func pdfText(ctx context.Context, data []byte) (string, error) {
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Input/output stay in pipes. No filename, shell, network client or temp file.
	cmd := exec.CommandContext(ctx, "pdftotext", "-layout", "-enc", "UTF-8", "-", "-")
	cmd.Stdin = bytes.NewReader(data)
	var out limitedText
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if out.exceeded {
		return "", ErrTextSize
	}
	if ctx.Err() != nil {
		return "", ErrTimeout
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "", ErrPDFMissing
	}
	if err != nil {
		return "", ErrInvalid
	}
	return out.String(), nil
}

func wordPart(name string) bool {
	if name == "word/document.xml" || name == "word/footnotes.xml" || name == "word/endnotes.xml" || name == "word/comments.xml" {
		return true
	}
	return strings.HasPrefix(name, "word/") && strings.Count(name, "/") == 1 && strings.HasSuffix(name, ".xml") &&
		(strings.HasPrefix(name, "word/header") || strings.HasPrefix(name, "word/footer"))
}

func docxText(ctx context.Context, data []byte) (string, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > 512 {
		return "", ErrInvalid
	}
	var total uint64
	var main *zip.File
	parts := []*zip.File{}
	seen := map[string]bool{}
	for _, file := range z.File {
		if seen[file.Name] {
			return "", ErrInvalid
		}
		seen[file.Name] = true
		if !wordPart(file.Name) {
			continue
		}
		if file.UncompressedSize64 > maxXMLBytes || total > maxXMLBytes-file.UncompressedSize64 {
			return "", ErrTextSize
		}
		total += file.UncompressedSize64
		if file.Name == "word/document.xml" {
			main = file
		} else {
			parts = append(parts, file)
		}
	}
	if main == nil {
		return "", ErrInvalid
	}
	parts = append([]*zip.File{main}, parts...)
	var out limitedText
	for _, part := range parts {
		if ctx.Err() != nil {
			return "", ErrTimeout
		}
		r, err := part.Open()
		if err != nil {
			return "", ErrInvalid
		}
		err = readWordXML(ctx, io.LimitReader(r, maxXMLBytes+1), &out)
		r.Close()
		if err != nil {
			return "", err
		}
		if _, err := out.Write([]byte("\n")); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

func readWordXML(ctx context.Context, r io.Reader, out *limitedText) error {
	d := xml.NewDecoder(r)
	textDepth := 0
	for {
		if ctx.Err() != nil {
			return ErrTimeout
		}
		token, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrInvalid
		}
		var value string
		switch tok := token.(type) {
		case xml.StartElement:
			if !wordNamespace(tok.Name.Space) {
				continue
			}
			switch tok.Name.Local {
			case "t", "delText", "instrText":
				textDepth++
			case "tab":
				value = "\t"
			case "br", "cr":
				value = "\n"
			}
		case xml.EndElement:
			if !wordNamespace(tok.Name.Space) {
				continue
			}
			switch tok.Name.Local {
			case "t", "delText", "instrText":
				textDepth--
			case "p", "tr":
				value = "\n"
			case "tc":
				value = "\t"
			}
		case xml.CharData:
			if textDepth > 0 {
				value = string(tok)
			}
		}
		if _, err := out.Write([]byte(value)); err != nil {
			return err
		}
	}
}

func wordNamespace(s string) bool {
	return s == "http://schemas.openxmlformats.org/wordprocessingml/2006/main" ||
		s == "http://purl.oclc.org/ooxml/wordprocessingml/main"
}
