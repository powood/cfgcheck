package analyzer

import (
	"fmt"
	"slices"
)

type Entry struct {
	Path     string
	Key      string
	Value    any
	Siblings map[string]any
}

// Walk рекурсивно раскладывает дерево YAML/JSON в плоский список конечных полей.
func Walk(root any) []Entry {
	var entries []Entry
	walkNode(root, "", "", nil, &entries)
	return entries
}

func walkNode(node any, path, key string, siblings map[string]any, out *[]Entry) {
	if node == nil {
		return
	}

	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys) // детерминированный порядок обхода map

		for _, k := range keys {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			walkNode(v[k], childPath, k, v, out)
		}

	case map[any]any:
		normalized := make(map[string]any, len(v))
		for k, val := range v {
			normalized[fmt.Sprint(k)] = val
		}
		walkNode(normalized, path, key, siblings, out)

	case []any:
		for i, item := range v {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			walkNode(item, elemPath, key, siblings, out)
		}

	default:
		*out = append(*out, Entry{
			Path:     path,
			Key:      key,
			Value:    v,
			Siblings: siblings,
		})
	}
}
