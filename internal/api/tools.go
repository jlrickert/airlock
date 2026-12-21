package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) listBuiltins(w http.ResponseWriter, _ *http.Request) error {
	var out []wire.BuiltinInfo
	for _, n := range builtin.Names() {
		t, _ := builtin.Get(n)
		out = append(out, wire.BuiltinInfo{Tool: t, Tags: builtin.Tags()})
	}
	return ok(w, out)
}

func (s *Server) getBuiltin(w http.ResponseWriter, r *http.Request) error {
	t, found := builtin.Get(r.PathValue("name"))
	if !found {
		return &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound, Message: "no such built-in tool"}}
	}
	return ok(w, wire.BuiltinInfo{Tool: t, Tags: builtin.Tags()})
}

// listTags lists every tag in use, with the connections and tools that
// carry it.
func (s *Server) listTags(w http.ResponseWriter, _ *http.Request) error {
	tags, err := s.Owner.Store.TagIndex()
	if err != nil {
		return err
	}
	return ok(w, tags)
}

// readOutput pages through the full output of an owner's tool run:
// ?stream=stdout|stderr&offset=N&length=N.
func (s *Server) readOutput(w http.ResponseWriter, r *http.Request) error {
	if s.Tools == nil {
		return badRequest("no gateway configured")
	}
	q := r.URL.Query()
	num := func(name string) (int, error) {
		v := q.Get(name)
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, badRequest("%s must be a number of bytes", name)
		}
		return n, nil
	}
	offset, err := num("offset")
	if err != nil {
		return err
	}
	length, err := num("length")
	if err != nil {
		return err
	}
	stream := q.Get("stream")
	if stream != "" && stream != "stdout" && stream != "stderr" {
		return badRequest("stream must be stdout or stderr")
	}
	page, found := s.Tools.ReadOutput(r.PathValue("id"), stream, offset, length)
	if !found {
		return fmt.Errorf("output %s: %w (it may have expired)", r.PathValue("id"), store.ErrNotFound)
	}
	return ok(w, page)
}

func (s *Server) runTool(w http.ResponseWriter, r *http.Request) error {
	if s.Tools == nil {
		return badRequest("no gateway configured")
	}
	var req wire.ToolRun
	if err := decode(r, &req); err != nil {
		return err
	}
	if _, err := s.Owner.Store.GetConnection(req.Connection); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	isErr, res, err := s.Tools.RunAsOwner(ctx, who(r), r.PathValue("name"), req.Connection, req.Params, req.DryRun)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return badRequest("%v", err)
	}
	return ok(w, wire.ToolRunResult{IsError: isErr, Result: res})
}
