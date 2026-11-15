// Package web embeds the dashboard and the chat page so they ship inside the single binary.
package web

import _ "embed"

//go:embed workspace.html
var Workspace []byte

//go:embed index.html
var Index []byte

//go:embed chat.html
var Chat []byte

//go:embed analysis.html
var Analysis []byte

//go:embed policy.html
var Policy []byte

//go:embed console.css
var ConsoleCSS []byte

//go:embed console.js
var ConsoleJS []byte
