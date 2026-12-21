package api

import (
	"net/http"
	"strconv"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func versionView(v store.ScriptVersion, withBody bool) wire.ScriptVersion {
	out := wire.ScriptVersion{Version: v.Version, Definition: v.Definition, SHA256: v.SHA256, Note: v.Note, Created: v.Created}
	if withBody {
		out.Body = string(v.Body)
	}
	return out
}

func (s *Server) listScripts(w http.ResponseWriter, _ *http.Request) error {
	cur, err := s.Owner.Store.CurrentScripts()
	if err != nil {
		return err
	}
	list, err := s.Owner.Store.ListScripts()
	if err != nil {
		return err
	}
	out := make([]wire.ScriptSummary, 0, len(list))
	for _, sc := range list {
		d := cur[sc.Name].Definition
		out = append(out, wire.ScriptSummary{Name: sc.Name, Type: d.Type, Description: d.Description, Writes: d.Writes,
			Fanout: d.Fanout, Stream: d.Stream, Tags: d.ToolTags(), Current: sc.Current, Latest: sc.Latest, Updated: sc.Updated})
	}
	return ok(w, out)
}

func (s *Server) saveScript(w http.ResponseWriter, r *http.Request, mode store.SaveMode) error {
	var req wire.ScriptSave
	if err := decode(r, &req); err != nil {
		return err
	}
	if name := r.PathValue("name"); name != "" && req.Definition.Name != name {
		return badRequest("definition name %q does not match %q", req.Definition.Name, name)
	}
	v, err := s.Owner.SaveScript(who(r), req.Definition, []byte(req.Body), store.ScriptEdit{Note: req.Note, Mode: mode, Base: req.Base})
	if err != nil {
		return err
	}
	sc, _, err := s.Owner.Store.GetScript(v.Script)
	if err != nil {
		return err
	}
	view := wire.ScriptView{Name: sc.Name, Current: sc.Current, Latest: sc.Latest, Version: versionView(v, true)}
	if mode == store.SaveCreate {
		return created(w, view)
	}
	return ok(w, view)
}

func (s *Server) createScript(w http.ResponseWriter, r *http.Request) error {
	return s.saveScript(w, r, store.SaveCreate)
}

func (s *Server) updateScript(w http.ResponseWriter, r *http.Request) error {
	return s.saveScript(w, r, store.SaveUpdate)
}

func (s *Server) validateScript(w http.ResponseWriter, r *http.Request) error {
	var req wire.ScriptSave
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := store.CheckScript(req.Definition, []byte(req.Body)); err != nil {
		return err
	}
	return ok(w, map[string]bool{"valid": true})
}

func (s *Server) getScript(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	sc, v, err := s.Owner.Store.GetScript(name)
	if err != nil {
		return err
	}
	if q := r.URL.Query().Get("version"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 {
			return badRequest("version must be a positive integer")
		}
		if v, err = s.Owner.Store.ScriptVersionAt(name, n); err != nil {
			return err
		}
	}
	return ok(w, wire.ScriptView{Name: sc.Name, Current: sc.Current, Latest: sc.Latest, Version: versionView(v, true)})
}

func (s *Server) scriptHistory(w http.ResponseWriter, r *http.Request) error {
	hist, err := s.Owner.Store.ScriptHistory(r.PathValue("name"))
	if err != nil {
		return err
	}
	out := make([]wire.ScriptVersion, len(hist))
	for i, v := range hist {
		out[i] = versionView(v, false)
	}
	return ok(w, out)
}

func (s *Server) rollbackScript(w http.ResponseWriter, r *http.Request) error {
	var req wire.RollbackRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := s.Owner.RollbackScript(who(r), r.PathValue("name"), req.Version); err != nil {
		return err
	}
	return s.getScript(w, r)
}

func (s *Server) deleteScript(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteScript(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) scriptTypes(w http.ResponseWriter, _ *http.Request) error {
	var out []wire.ScriptType
	for _, t := range spec.Types() {
		out = append(out, wire.ScriptType{Type: t, Interpreter: spec.DefaultInterpreters[t]})
	}
	return ok(w, out)
}
