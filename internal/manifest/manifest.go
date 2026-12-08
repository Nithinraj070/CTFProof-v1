// Package manifest validates one data-only CTFd-style challenge.yml document.
// Parsing always runs in the trusted, resource-limited worker.
package manifest

import (
	"context"
	"errors"

	"ctfproof.local/ctfproof/internal/limits"
	yaml "go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

var ErrIncomplete = errors.New("manifest validation incomplete")

const (
	workerMarker = "manifest-v1"
	responseSize = 16
	statusBad    = 1
	statusGood   = 2
)

type Result struct {
	Nodes uint32
}

func Parse(ctx context.Context, data []byte) (Result, error) {
	if len(data) == 0 || uint64(len(data)) > limits.MaxManifestBytes {
		return Result{}, ErrIncomplete
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limits.OperationDeadline)
		defer cancel()
	}
	return runWorker(ctx, data)
}

type parserLimits struct {
	depthCalls uint32
}

func (p *parserLimits) CheckDepth(depth int, _ *loaderlimits.DepthContext) error {
	p.depthCalls++
	if depth > limits.MaxYAMLDepth {
		return ErrIncomplete
	}
	return nil
}

func (p *parserLimits) CheckAlias(aliasCount, _ int) error {
	if aliasCount > limits.MaxYAMLAliases {
		return ErrIncomplete
	}
	return nil
}

func parseDocument(data []byte) (uint32, error) {
	if len(data) == 0 || uint64(len(data)) > limits.MaxManifestBytes {
		return 0, ErrIncomplete
	}
	policy := &parserLimits{}
	var root yaml.Node
	if err := yaml.Load(data, &root,
		yaml.WithUniqueKeys(),
		yaml.WithPlugin(policy),
	); err != nil {
		return 0, ErrIncomplete
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return 0, ErrIncomplete
	}
	nodes := uint32(0)
	seenName := false
	invalid := false
	var walk func(*yaml.Node) bool
	walk = func(node *yaml.Node) bool {
		nodes++
		if nodes > limits.MaxYAMLNodes {
			return false
		}
		if node.Anchor != "" || node.Kind == yaml.AliasNode {
			invalid = true
		}
		switch node.Tag {
		case "", "!!map", "!!seq", "!!str", "!!int", "!!bool", "!!null", "!!float", "!!timestamp", "!!binary":
		default:
			invalid = true
		}
		if node.Kind == yaml.MappingNode {
			keys := make(map[string]struct{}, len(node.Content)/2)
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
					invalid = true
					continue
				}
				if _, exists := keys[key.Value]; exists {
					invalid = true
				} else {
					keys[key.Value] = struct{}{}
				}
				if node == root.Content[0] && key.Value == "name" {
					if value.Kind != yaml.ScalarNode || value.Tag != "!!str" || value.Value == "" {
						invalid = true
					} else {
						seenName = true
					}
				}
			}
		}
		for _, child := range node.Content {
			if !walk(child) {
				return false
			}
		}
		return true
	}
	if !walk(&root) || invalid || !seenName {
		return nodes, ErrIncomplete
	}
	return nodes, nil
}
