package webui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html style.css app.js mars-mark.png favicon.png apple-touch-icon.png
var files embed.FS

func Handler() http.Handler {
	sub, _ := fs.Sub(files, ".")
	return http.FileServer(http.FS(sub))
}
