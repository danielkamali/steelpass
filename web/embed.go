// Package web holds the built frontend (web/dist), embedded into the binary.
// Run `make build` (which runs the web build first) to fill dist/.
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
