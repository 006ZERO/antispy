package gateway

import (
	"errors"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/document"
	"github.com/gju-team/antispy/internal/policy"
)

// extractDocument accepts one file and returns only reviewable text. It does not
// call any model, record the filename/content in audit, or change chat policy.
func (g *Gateway) extractDocument(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(deliveryHeader, deliveryNotSent)
	r.Body = http.MaxBytesReader(w, r.Body, g.requestLimit(4<<20))
	reader, err := r.MultipartReader()
	if err != nil {
		writeErr(w, 400, "invalid_document", "Send one multipart file named file.")
		return
	}
	part, err := reader.NextPart()
	if err != nil {
		documentReadError(w, err)
		return
	}
	name := part.FileName()
	if part.FormName() != "file" || name == "" || len(name) > 255 || !utf8.ValidString(name) {
		writeErr(w, 400, "invalid_document", "Send one file with a valid filename.")
		return
	}
	data, err := io.ReadAll(io.LimitReader(part, document.MaxFileBytes+1))
	if err != nil {
		documentReadError(w, err)
		return
	}
	if len(data) > document.MaxFileBytes {
		writeErr(w, 413, "document_too_large", document.ErrFileSize.Error())
		return
	}
	if _, err = reader.NextPart(); err != io.EOF {
		if err == nil {
			writeErr(w, 400, "invalid_document", "Attach one document at a time.")
		} else {
			documentReadError(w, err)
		}
		return
	}
	text, err := document.Extract(r.Context(), name, data)
	if err != nil {
		status := http.StatusUnprocessableEntity
		switch err {
		case document.ErrUnsupported:
			status = http.StatusUnsupportedMediaType
		case document.ErrFileSize, document.ErrTextSize:
			status = http.StatusRequestEntityTooLarge
		case document.ErrPDFMissing:
			status = http.StatusServiceUnavailable
		case document.ErrTimeout:
			status = http.StatusRequestTimeout
		}
		writeErr(w, status, "document_extraction_failed", err.Error())
		return
	}
	// Apply the restricted-record rule before returning a preview. This fast
	// inspection makes no classifier or name-model calls, even in strict mode.
	counts := map[string]int{}
	for _, finding := range g.det.Scan(text) {
		counts[finding.Type]++
	}
	if counts[detect.TypeStudentRecord] > 0 && g.pol.Decide(counts).Action == policy.Block {
		w.Header().Set("X-Antispy-Action", string(policy.Block))
		w.Header().Set("X-Antispy-Route", "none")
		w.Header().Set("X-Antispy-Entities", "STUDENT_RECORD=1")
		writeErr(w, 400, "antispy_document_blocked", "Student registration and track-change forms are blocked by policy. No AI model received this document. The upload was not saved to disk.")
		return
	}
	writeJSON(w, 200, map[string]any{"text": text, "bytes": len(text)})
}

func documentReadError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, 413, "request_too_large", "Upload exceeds the configured request limit.")
	} else {
		writeErr(w, 400, "invalid_document", "Could not read the complete uploaded file.")
	}
}
