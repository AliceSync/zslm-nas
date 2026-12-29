// Package static shares the project's original artwork between the NAS
// desktop and the standalone relay, without a CDN or a second image copy.
package static

import _ "embed"

//go:embed coast.png
var Coast []byte

//go:embed logo.svg
var Logo []byte
