package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
)

// bScripts holds each script's record, bScriptVersions a bucket per script
// of its versions.
var (
	bScripts        = bucket("scripts")
	bScriptVersions = bucket("script_versions")
)

// Script is a named tool whose versions are kept forever; Current is the
// version that runs.
type Script struct {
	Name    string    `json:"name"`
	Current int       `json:"current"`
	Latest  int       `json:"latest"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}

// ScriptVersion is one immutable saved version of a script.
type ScriptVersion struct {
	Script     string          `json:"script"`
	Version    int             `json:"version"`
	Definition spec.Definition `json:"definition"`
	Body       []byte          `json:"body"`
	SHA256     string          `json:"sha256"`
	Note       string          `json:"note,omitempty"`
	Created    time.Time       `json:"created"`
}

// SaveMode says whether SaveScript may create, update, or both.
type SaveMode int

// Save modes. The zero mode, SaveAny, creates or updates.
const (
	SaveAny SaveMode = iota
	SaveCreate
	SaveUpdate
)

// ScriptEdit says how SaveScript saves.
type ScriptEdit struct {
	// Note is kept with the version.
	Note string
	Mode SaveMode
	// Base, when set, is the latest version the edit started from. A
	// later one makes the save ErrStale, so two editors cannot overwrite
	// each other unseen; the caller may save again knowingly.
	Base int
}

// CheckScript validates a definition and body the way SaveScript does,
// without touching the store.
func CheckScript(def spec.Definition, body []byte) error {
	if builtin.Reserved(def.Name) {
		return invalid("%q is the name of a built-in tool", def.Name)
	}
	if len(body) == 0 {
		return invalid("script body is empty")
	}
	if len(body) > spec.MaxScriptSize {
		return invalid("script body is larger than %d bytes", spec.MaxScriptSize)
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return invalid("script body contains a NUL byte")
	}
	if !utf8.Valid(body) {
		return invalid("script body is not valid UTF-8")
	}
	d := def
	if err := d.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

func versionKey(v int) []byte { return fmt.Appendf(nil, "%08d", v) }

func scriptHash(def spec.Definition, body []byte) (string, error) {
	dj, err := json.Marshal(def)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(dj)
	h.Write([]byte{0})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SaveScript validates and saves a new version and makes it current. If
// the definition and body equal the current version, nothing is written
// and the current version is returned.
func (s *Store) SaveScript(def spec.Definition, body []byte, e ScriptEdit) (ScriptVersion, error) {
	if err := CheckScript(def, body); err != nil {
		return ScriptVersion{}, err
	}
	sum, err := scriptHash(def, body)
	if err != nil {
		return ScriptVersion{}, err
	}
	var out ScriptVersion
	changed := false
	err = s.db.Update(func(tx *bolt.Tx) error {
		scripts := tx.Bucket(bScripts)
		sc, found, err := getJSON[Script](scripts, def.Name)
		if err != nil {
			return err
		}
		switch {
		case found && e.Mode == SaveCreate:
			return exists("script", def.Name)
		case !found && e.Mode == SaveUpdate:
			return notFound("script", def.Name)
		case found && e.Base != 0 && sc.Latest != e.Base:
			return fmt.Errorf("script %q: version %d was saved after version %d, where the edit began: %w", def.Name, sc.Latest, e.Base, ErrStale)
		}
		if found {
			if err := checkScriptUse(tx, def); err != nil {
				return err
			}
		}
		vb, err := tx.Bucket(bScriptVersions).CreateBucketIfNotExists([]byte(def.Name))
		if err != nil {
			return err
		}
		now := s.now()
		if found {
			cur, ok, err := getJSON[ScriptVersion](vb, string(versionKey(sc.Current)))
			if err != nil {
				return err
			}
			if ok && cur.SHA256 == sum {
				out = cur
				return nil
			}
		} else {
			sc = Script{Name: def.Name, Created: now}
		}
		sc.Latest++
		sc.Current = sc.Latest
		sc.Updated = now
		out = ScriptVersion{Script: def.Name, Version: sc.Latest, Definition: def, Body: body, SHA256: sum, Note: e.Note, Created: now}
		if err := putJSON(vb, versionKey(out.Version), out); err != nil {
			return err
		}
		changed = true
		return putJSON(scripts, []byte(def.Name), sc)
	})
	if err == nil && changed {
		s.notify()
	}
	return out, err
}

// checkScriptUse refuses a new version that no longer fits how the script
// is used: a script behind a service must stay a stream script that takes
// the service's params.
func checkScriptUse(tx *bolt.Tx, def spec.Definition) error {
	conns, err := listJSON[Connection](tx.Bucket(bConnections))
	if err != nil {
		return err
	}
	d := def
	if err := d.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	for _, c := range conns {
		for sname, svc := range c.Services {
			if svc.Script != def.Name {
				continue
			}
			if !def.Stream {
				return invalid("script %q is behind service %s/%s and must stay a stream script", def.Name, c.Name, sname)
			}
			if _, err := d.Params.Validate(svc.Params); err != nil {
				return invalid("service %s/%s gives this script params it would no longer take: %v", c.Name, sname, err)
			}
		}
	}
	return nil
}

// GetScript returns a script and its current version.
func (s *Store) GetScript(name string) (Script, ScriptVersion, error) {
	var sc Script
	var v ScriptVersion
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		sc, found, err = getJSON[Script](tx.Bucket(bScripts), name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("script", name)
		}
		v, err = scriptVersion(tx, name, sc.Current)
		return err
	})
	return sc, v, err
}

// ScriptVersionAt returns one version of a script.
func (s *Store) ScriptVersionAt(name string, version int) (ScriptVersion, error) {
	var v ScriptVersion
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		v, err = scriptVersion(tx, name, version)
		return err
	})
	return v, err
}

func scriptVersion(tx *bolt.Tx, name string, version int) (ScriptVersion, error) {
	vb := tx.Bucket(bScriptVersions).Bucket([]byte(name))
	if vb == nil {
		return ScriptVersion{}, notFound("script", name)
	}
	v, found, err := getJSON[ScriptVersion](vb, string(versionKey(version)))
	if err != nil {
		return v, err
	}
	if !found {
		return v, notFound("script version", fmt.Sprintf("%s@%d", name, version))
	}
	return v, nil
}

// ListScripts returns all scripts sorted by name.
func (s *Store) ListScripts() ([]Script, error) {
	var out []Script
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Script](tx.Bucket(bScripts))
		return err
	})
	return out, err
}

// CurrentScripts returns the current version of every script, keyed by name.
func (s *Store) CurrentScripts() (map[string]ScriptVersion, error) {
	out := map[string]ScriptVersion{}
	err := s.db.View(func(tx *bolt.Tx) error {
		scripts, err := listJSON[Script](tx.Bucket(bScripts))
		if err != nil {
			return err
		}
		for _, sc := range scripts {
			v, err := scriptVersion(tx, sc.Name, sc.Current)
			if err != nil {
				return err
			}
			out[sc.Name] = v
		}
		return nil
	})
	return out, err
}

// ScriptHistory returns every version of a script, oldest first.
func (s *Store) ScriptHistory(name string) ([]ScriptVersion, error) {
	var out []ScriptVersion
	err := s.db.View(func(tx *bolt.Tx) error {
		vb := tx.Bucket(bScriptVersions).Bucket([]byte(name))
		if vb == nil {
			return notFound("script", name)
		}
		var err error
		out, err = listJSON[ScriptVersion](vb)
		return err
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, err
}

// RollbackScript makes an earlier version current again.
func (s *Store) RollbackScript(name string, version int) error {
	return s.update(func(tx *bolt.Tx) error {
		scripts := tx.Bucket(bScripts)
		sc, found, err := getJSON[Script](scripts, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("script", name)
		}
		v, err := scriptVersion(tx, name, version)
		if err != nil {
			return err
		}
		if err := checkScriptUse(tx, v.Definition); err != nil {
			return err
		}
		sc.Current = v.Version
		sc.Updated = s.now()
		return putJSON(scripts, []byte(name), sc)
	})
}

// DeleteScript removes a script and all its versions. It refuses while a
// connection's service runs the script.
func (s *Store) DeleteScript(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		scripts := tx.Bucket(bScripts)
		if scripts.Get([]byte(name)) == nil {
			return notFound("script", name)
		}
		var users []string
		conns, err := listJSON[Connection](tx.Bucket(bConnections))
		if err != nil {
			return err
		}
		for _, c := range conns {
			for sname, svc := range c.Services {
				if svc.Script == name {
					users = append(users, c.Name+"/"+sname)
				}
			}
		}
		if len(users) > 0 {
			slices.Sort(users)
			return fmt.Errorf("script %q is behind services %v: %w", name, users, ErrInUse)
		}
		if err := tx.Bucket(bScriptVersions).DeleteBucket([]byte(name)); err != nil && !errors.Is(err, berrors.ErrBucketNotFound) {
			return err
		}
		return scripts.Delete([]byte(name))
	})
}
