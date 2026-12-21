package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/builtin"
)

type builtinData struct {
	Tool   *builtin.Tool
	Params []paramRow
	CanRun bool
}

func (s *Server) builtinPage(w http.ResponseWriter, r *http.Request) {
	t, ok := builtin.Get(r.PathValue("name"))
	if !ok {
		s.notFound(w, r)
		return
	}
	s.show(w, r, "builtin", t.Name, "/scripts", builtinData{Tool: t, Params: paramRows(t.Params), CanRun: s.cfg.Tools != nil}, http.StatusOK)
}
