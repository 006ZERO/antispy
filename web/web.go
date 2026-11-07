// Package web embeds the dashboard and the chat page so they ship inside the single binary.
package web

import _ "embed"

//go:embed index.html
var Index []byte

//go:embed chat.html
var Chat []byte
