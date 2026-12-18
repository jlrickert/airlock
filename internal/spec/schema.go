package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// Schema is the strict JSON Schema subset a tool's parameters are described
// with. It is always an object with additionalProperties false.
type Schema struct {
	Type                 string               `json:"type"`
	AdditionalProperties *bool                `json:"additionalProperties"`
	Required             []string             `json:"required,omitempty"`
	Properties           map[string]*Property `json:"properties"`
}

// Property describes one parameter.
type Property struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`

	// string
	Enum      []string `json:"enum,omitempty"`
	Pattern   string   `json:"pattern,omitempty"`
	MaxLength *int     `json:"maxLength,omitempty"`

	// integer
	Minimum *int64 `json:"minimum,omitempty"`
	Maximum *int64 `json:"maximum,omitempty"`

	// array
	Items    *Property `json:"items,omitempty"`
	MaxItems *int      `json:"maxItems,omitempty"`

	Default json.RawMessage `json:"default,omitempty"`

	AllowLeadingDash bool `json:"x-allowLeadingDash,omitempty"`
}

// patterns caches compiled patterns. Schemas are shared between goroutines
// (built-in tools are package globals), so the cache lives here rather
// than on the Property.
var patterns sync.Map // pattern -> *regexp.Regexp

func compilePattern(pattern string) (*regexp.Regexp, error) {
	if re, ok := patterns.Load(pattern); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	patterns.Store(pattern, re)
	return re, nil
}

// Kinds of parameter values.
const (
	KindString  = "string"
	KindInteger = "integer"
	KindBoolean = "boolean"
	KindArray   = "array"
)

// ReservedParams are added by the gateway to every tool and can't be declared.
var ReservedParams = map[string]bool{"target": true, "targets": true, "labels": true, "dry_run": true}

// flagGroupRe matches a leading RE2 flag group such as (?s) or (?i).
var flagGroupRe = regexp.MustCompile(`^\(\?[imsU]+\)`)

var paramNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Limits that keep a single argument and a whole parameter set bounded.
const (
	MaxStringLength = 64 << 10
	MaxArrayItems   = 1024
	MaxProperties   = 64
)

// Value is one validated parameter value. Exactly one field is meaningful,
// according to Kind.
type Value struct {
	Kind string
	Str  string
	Int  int64
	Bool bool
	List []string
}

// Scalar reports whether the value is a string, integer or boolean.
func (v Value) Scalar() bool { return v.Kind != KindArray }

// Text renders a scalar value as the single argument it becomes.
func (v Value) Text() string {
	switch v.Kind {
	case KindInteger:
		return fmt.Sprintf("%d", v.Int)
	case KindBoolean:
		if v.Bool {
			return "true"
		}
		return "false"
	default:
		return v.Str
	}
}

// JSON returns the value as a plain Go value for encoding.
func (v Value) JSON() any {
	switch v.Kind {
	case KindInteger:
		return v.Int
	case KindBoolean:
		return v.Bool
	case KindArray:
		if v.List == nil {
			return []string{}
		}
		return v.List
	default:
		return v.Str
	}
}

// Values is a validated parameter set, defaults applied.
type Values map[string]Value

// MarshalJSON encodes the values as a plain JSON object.
func (vs Values) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(vs))
	for k, v := range vs {
		m[k] = v.JSON()
	}
	return json.Marshal(m)
}

// Problems collects validation messages.
type Problems []string

func (p *Problems) add(format string, args ...any) { *p = append(*p, fmt.Sprintf(format, args...)) }

// Err returns nil when there are no problems.
func (p Problems) Err() error {
	if len(p) == 0 {
		return nil
	}
	return &ProblemError{Problems: p}
}

// ProblemError carries every problem found.
type ProblemError struct{ Problems []string }

func (e *ProblemError) Error() string { return strings.Join(e.Problems, "; ") }

// Check validates the schema itself and prepares it for use. It must be
// called before Validate.
func (s *Schema) Check() error {
	var p Problems
	if s.Type != "object" {
		p.add(`params: "type" must be "object"`)
	}
	if s.AdditionalProperties == nil || *s.AdditionalProperties {
		p.add(`params: "additionalProperties" must be false`)
	}
	if len(s.Properties) > MaxProperties {
		p.add("params: at most %d properties", MaxProperties)
	}
	for _, name := range sortedKeys(s.Properties) {
		prop := s.Properties[name]
		if !paramNameRe.MatchString(name) {
			p.add("params: property name %q must match %s", name, paramNameRe)
		}
		if ReservedParams[name] {
			p.add("params: property name %q is reserved", name)
		}
		if prop == nil {
			p.add("params.%s: missing definition", name)
			continue
		}
		prop.check("params."+name, &p, false)
	}
	seen := map[string]bool{}
	for _, r := range s.Required {
		if seen[r] {
			p.add("params: %q listed twice in required", r)
		}
		seen[r] = true
		if _, ok := s.Properties[r]; !ok {
			p.add("params: required %q is not a property", r)
		}
	}
	return p.Err()
}

func (prop *Property) check(path string, p *Problems, isItem bool) {
	switch prop.Type {
	case KindString:
		hasEnum := len(prop.Enum) > 0
		hasPattern := prop.Pattern != ""
		switch {
		case hasEnum && hasPattern:
			p.add("%s: use either enum or pattern, not both", path)
		case hasEnum:
			for _, e := range prop.Enum {
				if strings.HasPrefix(e, "-") && !prop.AllowLeadingDash {
					p.add("%s: enum value %q starts with '-' (set x-allowLeadingDash to allow)", path, e)
				}
				if strings.ContainsRune(e, 0) || !utf8.ValidString(e) {
					p.add("%s: enum value %q is not valid text", path, e)
				}
			}
		case hasPattern:
			body := flagGroupRe.ReplaceAllString(prop.Pattern, "")
			if !strings.HasPrefix(body, "^") || !strings.HasSuffix(body, "$") || strings.HasSuffix(body, `\$`) {
				p.add("%s: pattern must be anchored with ^ and $", path)
			}
			if _, err := compilePattern(prop.Pattern); err != nil {
				p.add("%s: invalid pattern: %v", path, err)
			}
			if prop.MaxLength == nil {
				p.add("%s: a pattern needs maxLength", path)
			}
		default:
			p.add("%s: a string needs enum, or pattern with maxLength", path)
		}
		if prop.MaxLength != nil && (*prop.MaxLength < 1 || *prop.MaxLength > MaxStringLength) {
			p.add("%s: maxLength must be between 1 and %d", path, MaxStringLength)
		}
		if prop.Minimum != nil || prop.Maximum != nil || prop.Items != nil || prop.MaxItems != nil {
			p.add("%s: string takes only enum, pattern and maxLength", path)
		}
	case KindInteger:
		if prop.Minimum == nil || prop.Maximum == nil {
			p.add("%s: an integer needs minimum and maximum", path)
		} else if *prop.Minimum > *prop.Maximum {
			p.add("%s: minimum is greater than maximum", path)
		}
		if len(prop.Enum) > 0 || prop.Pattern != "" || prop.MaxLength != nil || prop.Items != nil || prop.MaxItems != nil {
			p.add("%s: integer takes only minimum and maximum", path)
		}
	case KindBoolean:
		if len(prop.Enum) > 0 || prop.Pattern != "" || prop.MaxLength != nil || prop.Minimum != nil || prop.Maximum != nil || prop.Items != nil || prop.MaxItems != nil {
			p.add("%s: boolean takes no constraints", path)
		}
	case KindArray:
		if isItem {
			p.add("%s: arrays can't be nested", path)
			return
		}
		if prop.MaxItems == nil || *prop.MaxItems < 1 || *prop.MaxItems > MaxArrayItems {
			p.add("%s: an array needs maxItems between 1 and %d", path, MaxArrayItems)
		}
		if prop.Items == nil {
			p.add("%s: an array needs items", path)
		} else if prop.Items.Type != KindString {
			p.add("%s.items: array items must be strings", path)
		} else {
			if prop.AllowLeadingDash {
				prop.Items.AllowLeadingDash = true
			}
			prop.Items.check(path+".items", p, true)
			if len(prop.Items.Default) > 0 {
				p.add("%s.items: items can't have a default", path)
			}
		}
		if len(prop.Enum) > 0 || prop.Pattern != "" || prop.MaxLength != nil || prop.Minimum != nil || prop.Maximum != nil {
			p.add("%s: array takes only items and maxItems", path)
		}
	case "":
		p.add("%s: missing type", path)
	default:
		p.add("%s: unsupported type %q", path, prop.Type)
	}
	if len(prop.Default) > 0 && !isItem {
		if _, err := prop.value(prop.Default); err != nil {
			p.add("%s: default: %v", path, err)
		}
	}
}

// Validate checks raw parameters against the schema, applies defaults and
// returns the validated values. Check must have succeeded first.
func (s *Schema) Validate(raw map[string]json.RawMessage) (Values, error) {
	var p Problems
	out := Values{}
	for _, name := range sortedKeys(raw) {
		prop, ok := s.Properties[name]
		if !ok || prop == nil {
			p.add("unknown parameter %q", name)
			continue
		}
		v, err := prop.value(raw[name])
		if err != nil {
			p.add("%s: %v", name, err)
			continue
		}
		out[name] = v
	}
	for _, name := range s.Required {
		if _, ok := raw[name]; !ok {
			p.add("missing required parameter %q", name)
		}
	}
	for _, name := range sortedKeys(s.Properties) {
		prop := s.Properties[name]
		if _, ok := out[name]; ok || prop == nil || len(prop.Default) == 0 {
			continue
		}
		if _, given := raw[name]; given {
			continue
		}
		v, err := prop.value(prop.Default)
		if err != nil {
			p.add("%s: default: %v", name, err)
			continue
		}
		out[name] = v
	}
	if err := p.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func (prop *Property) value(raw json.RawMessage) (Value, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return Value{}, errors.New("must not be null")
	}
	switch prop.Type {
	case KindString:
		var s string
		if err := decodeStrict(raw, &s); err != nil {
			return Value{}, errors.New("must be a string")
		}
		if err := prop.checkString(s); err != nil {
			return Value{}, err
		}
		return Value{Kind: KindString, Str: s}, nil
	case KindInteger:
		var n json.Number
		if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] == '"' {
			return Value{}, errors.New("must be an integer")
		}
		if err := decodeStrict(raw, &n); err != nil {
			return Value{}, errors.New("must be an integer")
		}
		i, err := n.Int64()
		if err != nil {
			return Value{}, errors.New("must be an integer")
		}
		if prop.Minimum != nil && i < *prop.Minimum {
			return Value{}, fmt.Errorf("must be at least %d", *prop.Minimum)
		}
		if prop.Maximum != nil && i > *prop.Maximum {
			return Value{}, fmt.Errorf("must be at most %d", *prop.Maximum)
		}
		return Value{Kind: KindInteger, Int: i}, nil
	case KindBoolean:
		var b bool
		if err := decodeStrict(raw, &b); err != nil {
			return Value{}, errors.New("must be a boolean")
		}
		return Value{Kind: KindBoolean, Bool: b}, nil
	case KindArray:
		var items []json.RawMessage
		if err := decodeStrict(raw, &items); err != nil {
			return Value{}, errors.New("must be an array of strings")
		}
		if prop.MaxItems != nil && len(items) > *prop.MaxItems {
			return Value{}, fmt.Errorf("at most %d items", *prop.MaxItems)
		}
		list := make([]string, 0, len(items))
		for i, it := range items {
			var s string
			if err := decodeStrict(it, &s); err != nil {
				return Value{}, fmt.Errorf("item %d must be a string", i)
			}
			if prop.Items == nil {
				return Value{}, errors.New("array has no item schema")
			}
			if err := prop.Items.checkString(s); err != nil {
				return Value{}, fmt.Errorf("item %d: %w", i, err)
			}
			list = append(list, s)
		}
		return Value{Kind: KindArray, List: list}, nil
	}
	return Value{}, fmt.Errorf("unsupported type %q", prop.Type)
}

func (prop *Property) checkString(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("must be valid UTF-8")
	}
	if strings.ContainsRune(s, 0) {
		return errors.New("must not contain NUL")
	}
	if strings.HasPrefix(s, "-") && !prop.AllowLeadingDash {
		return errors.New("must not start with '-'")
	}
	if len(prop.Enum) > 0 {
		if slices.Contains(prop.Enum, s) {
			return nil
		}
		return fmt.Errorf("must be one of %s", strings.Join(quoteAll(prop.Enum), ", "))
	}
	if prop.MaxLength != nil && utf8.RuneCountInString(s) > *prop.MaxLength {
		return fmt.Errorf("at most %d characters", *prop.MaxLength)
	}
	if prop.Pattern == "" {
		return errors.New("no enum or pattern")
	}
	re, err := compilePattern(prop.Pattern)
	if err != nil {
		return errors.New("invalid pattern")
	}
	if !re.MatchString(s) {
		return fmt.Errorf("must match %s", prop.Pattern)
	}
	return nil
}

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
