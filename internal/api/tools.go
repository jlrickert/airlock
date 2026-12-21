package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jlrickert/airlock/internal/wire"
)

// listTags lists every tag in use, with the connections and tools that
// carry it.
func (s *Server) listTags(w http.ResponseWriter, _ *http.Request) error {
	tags, err := s.Owner.Store.TagIndex()
	if err != nil {
		return err
	}
	return ok(w, tags)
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
