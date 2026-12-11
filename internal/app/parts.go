package app

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"clash-nexus/converter"
	"clash-nexus/converter/clash"
	"clash-nexus/converter/looninput"
)

func (s *Service) parseSource(source, target string, data []byte) (map[string]interface{}, *yaml.Node, []string, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" || source == "clash" {
		var warnings []string
		var config map[string]interface{}
		if err := yaml.Unmarshal(data, &config); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrInvalidYAML, err)
		}
		if config == nil {
			warnings = append(warnings, "empty YAML, generated skeleton config")
			config = map[string]interface{}{}
		}
		var rootNode yaml.Node
		_ = yaml.Unmarshal(data, &rootNode)
		return config, &rootNode, warnings, nil
	}
	if source != "loon" {
		return nil, nil, nil, fmt.Errorf("%w: %s", ErrUnknownSource, source)
	}
	if strings.EqualFold(target, "loon") {
		return nil, nil, nil, fmt.Errorf("%w: loon -> loon", ErrUnsupportedConversion)
	}
	config, warnings, err := looninput.Parse(data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrInvalidLoon, err)
	}
	return config, nil, warnings, nil
}

// ConvertNodesFrom converts only the proxy nodes from source format to the target's
// native remote-proxy / proxy-provider format.
func (s *Service) ConvertNodesFrom(source, target string, data []byte, options converter.Options) (Result, error) {
	conv, ok := s.Converter(target)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownTarget, target)
	}
	nodesConv, ok := conv.(converter.NodesConverter)
	if !ok {
		return Result{}, fmt.Errorf("%w: target %s does not support node export", ErrUnsupportedConversion, target)
	}

	config, rootNode, warnings, err := s.parseSource(source, target, data)
	if err != nil {
		return Result{}, err
	}

	expandWarnings, err := s.expandProxyProviders(target, config, rootNode, options)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrConvertFailed, err)
	}
	warnings = append(warnings, expandWarnings...)

	content, ext, convertWarnings, err := nodesConv.ConvertNodes(config, rootNode, options)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrConvertFailed, err)
	}
	warnings = append(warnings, convertWarnings...)

	return Result{
		Target:    conv.Name(),
		Filename:  "nodes." + conv.Name() + ext,
		Extension: ext,
		Content:   content,
		Warnings:  warnings,
	}, nil
}

// ConvertRulesFrom converts only the rules from source format to the target's
// native rule or rule-set format. When policy is empty, all rules are exported;
// when policy is non-empty, only rules targeting that policy are exported as a
// target-native rule-set (with policy stripped).
func (s *Service) ConvertRulesFrom(source, target string, data []byte, policy string, options converter.Options) (Result, error) {
	conv, ok := s.Converter(target)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrUnknownTarget, target)
	}
	rulesConv, ok := conv.(converter.RulesConverter)
	if !ok {
		return Result{}, fmt.Errorf("%w: target %s does not support rule export", ErrUnsupportedConversion, target)
	}

	config, rootNode, warnings, err := s.parseSource(source, target, data)
	if err != nil {
		return Result{}, err
	}

	policy = strings.TrimSpace(policy)
	content, ext, convertWarnings, err := rulesConv.ConvertRules(config, rootNode, policy, options)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrConvertFailed, err)
	}
	warnings = append(warnings, convertWarnings...)

	filename := "rules." + conv.Name() + ext
	if policy != "" {
		safePolicy := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(policy)
		filename = "rules." + safePolicy + "." + conv.Name() + ext
	}

	return Result{
		Target:    conv.Name(),
		Filename:  filename,
		Extension: ext,
		Content:   content,
		Warnings:  warnings,
		Policies:  clash.ExtractRulePolicies(config),
	}, nil
}
