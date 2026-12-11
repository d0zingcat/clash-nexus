// Package converter defines the common interface for Clash-config converters.
package converter

import "gopkg.in/yaml.v3"

// RemoteProviderOptions configures rewriting inline proxies and rules into
// remote proxy-providers / rule-providers backed by clash-nexus's own
// /api/subscribe/nodes and /api/subscribe/rules endpoints.
type RemoteProviderOptions struct {
	Enabled          bool
	NodesURL         string
	RuleURLForPolicy func(policy string) string
}

// Options carries target-specific conversion switches.
type Options struct {
	QXFinalProxyChain    bool
	ExpandProxyProviders bool
	BasePath             string
	// EgernBase holds an existing Egern YAML config. Only the Egern
	// converter honors it: subscription-owned keys are replaced with
	// freshly converted values while every other top-level key
	// (mitm, modules, rewrites, ...) is preserved verbatim.
	EgernBase       []byte
	RemoteProviders RemoteProviderOptions
}

// Converter converts a Clash (mihomo) YAML configuration to another format.
// Each implementation handles a specific target (e.g. Loon, Egern).
type Converter interface {
	// Name returns the short identifier used in CLI flags (e.g. "loon", "egern").
	Name() string
	// DefaultExtension returns the file extension for the generated output
	// (e.g. ".conf", ".yaml").
	DefaultExtension() string
	// Convert transforms the parsed Clash config map and its underlying YAML
	// node tree into the target format. The YAML node tree is provided so
	// converters can preserve key insertion order when needed.
	Convert(config map[string]interface{}, root *yaml.Node) ([]byte, []string, error)
}

// OptionConverter can consume target-specific conversion options.
type OptionConverter interface {
	ConvertWithOptions(config map[string]interface{}, root *yaml.Node, options Options) ([]byte, []string, error)
}

// NodesConverter exports only the proxy nodes in the target's native
// remote-proxy / proxy-provider format (without policy groups, rules, or
// general settings). It returns content, file extension, warnings, and error.
type NodesConverter interface {
	ConvertNodes(config map[string]interface{}, root *yaml.Node, options Options) ([]byte, string, []string, error)
}

// RulesConverter exports only the rules in the target's native format.
// When policy is empty, it exports all rules (combined).
// When policy is non-empty, it filters rules targeting that policy and
// formats them as a target-native rule-set (with the policy action stripped).
// It returns content, file extension, warnings, and error.
type RulesConverter interface {
	ConvertRules(config map[string]interface{}, root *yaml.Node, policy string, options Options) ([]byte, string, []string, error)
}
