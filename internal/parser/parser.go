package parser

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	ErrUnsupportedFormat = errors.New("unsupported config format")
	ErrEmptyConfig       = errors.New("empty configuration")
)

type Parser interface {
	Parse(data []byte) (any, error)
}

type Registry struct {
	parsers map[string]Parser
}

type JSONParser struct{}

type YAMLParser struct{}

func (JSONParser) Parse(data []byte) (any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmptyConfig
	}

	var result any
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	if result == nil {
		return nil, ErrEmptyConfig
	}
	return result, nil
}

func (YAMLParser) Parse(data []byte) (any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmptyConfig
	}

	// Декодируем в цикле, чтобы поддержать multi-document YAML (разделитель ---).
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []any
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse yaml: %w", err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}

	if len(docs) == 0 {
		return nil, ErrEmptyConfig
	}
	if len(docs) == 1 {
		return docs[0], nil
	}
	return docs, nil
}

func NewRegistry() *Registry {
	r := &Registry{
		parsers: make(map[string]Parser),
	}
	r.Register(".json", JSONParser{})
	r.Register(".yaml", YAMLParser{})
	r.Register(".yml", YAMLParser{})
	return r
}

func (r *Registry) Register(ext string, p Parser) {
	r.parsers[strings.ToLower(ext)] = p
}

func (r *Registry) IsSupported(filename string) bool {
	_, ok := r.parsers[strings.ToLower(filepath.Ext(filename))]
	return ok
}

func (r *Registry) Parse(data []byte, filename string) (any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmptyConfig
	}
	if filename != "" {
		ext := strings.ToLower(filepath.Ext(filename))
		p, ok := r.parsers[ext]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedFormat, ext)
		}
		return p.Parse(data)
	}
	if json.Valid(data) {
		return r.parsers[".json"].Parse(data)
	}
	return r.parsers[".yaml"].Parse(data)
}
