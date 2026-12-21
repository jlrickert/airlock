package web

import (
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// tagPick is a tag field on a form: the tags already in use, each a
// checkbox, and a text field for new ones. So tags are picked from what
// exists rather than remembered.
type tagPick struct {
	// ID prefixes the element ids, so two pickers can share a page.
	ID      string
	Options []tagOption
	// New is the text of the new-tags field as it was sent.
	New   string
	Error string
}

type tagOption struct {
	Tag string
	On  bool
}

// makeTagPick offers the tags in use, plus any chosen that are not, with
// the chosen ones ticked.
func makeTagPick(id string, inUse, chosen []string, newText, problem string) tagPick {
	all := slices.Clone(inUse)
	for _, t := range chosen {
		if !slices.Contains(all, t) {
			all = append(all, t)
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	p := tagPick{ID: id, New: newText, Error: problem}
	for _, t := range all {
		p.Options = append(p.Options, tagOption{Tag: t, On: slices.Contains(chosen, t)})
	}
	return p
}

// splitTags reads tags separated by spaces or commas.
func splitTags(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// readTags reads a tag field from a parsed form: the ticked tags and the
// new ones, lower cased, sorted and without repeats. newText is the
// new-tags field as it was sent.
func readTags(form url.Values) (tags []string, newText string) {
	newText = form.Get("new_tags")
	in := slices.Clone(form["tags"])
	for _, t := range splitTags(newText) {
		in = append(in, strings.ToLower(t))
	}
	return spec.NormalizeTags(in), newText
}

// tagProblem says what is wrong with a script's own tags, or "".
func tagProblem(tags []string) string {
	for _, t := range tags {
		if spec.AutoTag(t) {
			return "Tags: " + t + " is set by airlock (script, builtin, the type and writes are)."
		}
	}
	if err := spec.CheckTags(tags); err != nil {
		return "Tags: " + err.Error() + ". Lowercase letters, digits, '.', '_' and '-'."
	}
	return ""
}

// tagIndex lists every tag in use, on connections and tools.
func (s *Server) tagIndex() ([]store.TagUse, error) {
	return s.cfg.Owner.Store.TagIndex()
}

// connectionTags are the tags in use on connections.
func (s *Server) connectionTags() ([]string, error) {
	idx, err := s.tagIndex()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range idx {
		if len(u.Connections) > 0 {
			out = append(out, u.Tag)
		}
	}
	return out, nil
}

// scriptTags are the tags owners have put on scripts, without the ones
// airlock sets itself.
func (s *Server) scriptTags() ([]string, error) {
	cur, err := s.cfg.Owner.Store.CurrentScripts()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range cur {
		out = append(out, v.Definition.Tags...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// ownTags drops the tags airlock sets itself.
func ownTags(tags []string) []string {
	return slices.DeleteFunc(slices.Clone(tags), spec.AutoTag)
}

// optionTags are the tags a pick offers.
func optionTags(p tagPick) []string {
	out := make([]string, 0, len(p.Options))
	for _, o := range p.Options {
		out = append(out, o.Tag)
	}
	return out
}
