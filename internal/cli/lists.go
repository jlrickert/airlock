package cli

import (
	"slices"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// editList applies --add-X and --remove-X flags to a list, keeping order
// and refusing to remove what is not there.
func editList[T comparable](list, add, remove []T, what string) ([]T, error) {
	out := slices.Clone(list)
	for _, r := range remove {
		i := slices.Index(out, r)
		if i < 0 {
			return nil, usagef("%s %v is not set", what, r)
		}
		out = slices.Delete(out, i, i+1)
	}
	for _, x := range add {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out, nil
}

// editMap applies --set-X K=V and --unset-X K flags to a map.
func editMap(m map[string]string, set, unset []string, what string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for _, k := range unset {
		if _, ok := out[k]; !ok {
			return nil, usagef("%s %q is not set", what, k)
		}
		delete(out, k)
	}
	add, err := kv(set, what)
	if err != nil {
		return nil, err
	}
	for k, v := range add {
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// localChanged reports whether any of the command's own flags (not the
// global ones) was given.
func localChanged(cmd *cobra.Command) bool {
	changed := false
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) { changed = changed || f.Changed })
	return changed
}
