// Package deploy embeds the compose bundle (compose.yml, Caddyfile, the Vector
// config, the patched Guacamole build context and .env.example) so
// `remotehound setup` can write a complete bundle from the image itself: a new
// install needs no git clone, and the files always match the image's version.
package deploy

import "embed"

// Bundle holds the files `remotehound setup` writes next to .env.
//
//go:embed compose.yml Caddyfile vector.toml guacamole .env.example
var Bundle embed.FS

// BundleFiles are the files setup writes, in order (.env.example is only the
// template for .env).
var BundleFiles = []string{
	"compose.yml",
	"Caddyfile",
	"vector.toml",
	"guacamole/Dockerfile",
	"guacamole/clipboard/clipboard.js",
	"guacamole/clipboard/guac-manifest.json",
}
