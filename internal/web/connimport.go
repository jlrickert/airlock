package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

type importData struct {
	Replace bool
	JSON    string
	// Results is what an import did.
	Results  []store.ImportResult
	Problems []string
}

func (s *Server) renderImport(w http.ResponseWriter, r *http.Request, page string, d importData, code int) {
	title := "Import connections"
	path := "/connections"
	if page == "credentials-import" {
		title, path = "Import credentials", "/credentials"
	}
	s.show(w, r, page, title, path, d, code)
}

func (s *Server) importConnectionsPage(w http.ResponseWriter, r *http.Request) {
	s.renderImport(w, r, "connections-import", importData{}, http.StatusOK)
}

// uploaded is the text of the form's file, or of its text field when no
// file was chosen.
func uploaded(r *http.Request, file, field string) (string, error) {
	f, _, err := r.FormFile(file)
	switch {
	case errors.Is(err, http.ErrMissingFile), errors.Is(err, http.ErrNotMultipart):
		return r.PostFormValue(field), nil
	case err != nil:
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFormBytes))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// importConnections reads a file in the format of airlock connection
// export. An item without host_key needs host_key_fingerprint: the key is
// read from the server and pinned only when it matches.
func (s *Server) importConnections(w http.ResponseWriter, r *http.Request) {
	d := importData{Replace: r.PostFormValue("replace") != ""}
	text, err := uploaded(r, "file", "json")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refuse := func(code int, problems ...string) {
		d.JSON, d.Problems = text, problems
		s.renderImport(w, r, "connections-import", d, code)
	}
	data := []byte(text)
	var items []wire.ConnectionFileItem
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&items); err != nil {
		refuse(http.StatusUnprocessableEntity, "The file is not a JSON list of connections: "+err.Error()+".")
		return
	}
	if len(items) == 0 {
		refuse(http.StatusUnprocessableEntity, "The file lists no connections.")
		return
	}
	res, err := s.cfg.Owner.ImportConnections(r.Context(), who(r), items, d.Replace)
	if err != nil {
		problems, code, ok := refusal(err, "connection", "")
		if !ok {
			s.fail(w, r, err)
			return
		}
		if errors.Is(err, store.ErrExists) {
			problems = []string{upperFirst(strings.TrimPrefix(err.Error(), "store: ")) + ". Tick Replace to overwrite."}
		}
		refuse(code, problems...)
		return
	}
	d.Results = res
	s.renderImport(w, r, "connections-import", d, http.StatusOK)
}
