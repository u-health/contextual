package plugin

import (
	"fmt"

	"github.com/golangci/plugin-module-register/register"
	"golang.org/x/tools/go/analysis"

	"github.com/u-health/contextual/analyzer"
)

type plugin struct {
	list []*analysis.Analyzer
}

func (p plugin) BuildAnalyzers() ([]*analysis.Analyzer, error) {
	return p.list, nil
}

func (p plugin) GetLoadMode() string {
	return register.LoadModeTypesInfo
}

// pluginConfig mirrors the YAML structure under the linter's settings block:
//
//	linters-settings:
//	  custom:
//	    contextual:
//	      settings:
//	        global-optional-keys:
//	          - "go.opentelemetry.io/otel/trace.traceContextKeyType"
//	        global-poison-keys:
//	          - "cloud.google.com/go/firestore.transactionInProgressKey"
type pluginConfig struct {
	GlobalOptionalKeys []string `mapstructure:"global-optional-keys"`
	GlobalPoisonKeys   []string `mapstructure:"global-poison-keys"`
}

func init() {
	register.Plugin("contextual", func(conf any) (register.LinterPlugin, error) {
		cfg, err := parseConfig(conf)
		if err != nil {
			return nil, fmt.Errorf("contextual: %w", err)
		}
		analyzer.Config.GlobalOptionalKeys = cfg.GlobalOptionalKeys
		analyzer.Config.GlobalPoisonKeys = cfg.GlobalPoisonKeys
		return plugin{list: []*analysis.Analyzer{analyzer.Analyzer}}, nil
	})
}

// parseConfig converts the raw conf value supplied by golangci-lint into a
// pluginConfig. golangci-lint delivers settings as map[string]any.
func parseConfig(conf any) (pluginConfig, error) {
	if conf == nil {
		return pluginConfig{}, nil
	}
	m, ok := conf.(map[string]any)
	if !ok {
		return pluginConfig{}, fmt.Errorf("settings must be a YAML mapping, got %T", conf)
	}

	var cfg pluginConfig
	var err error

	cfg.GlobalOptionalKeys, err = extractStringSlice(m, "global-optional-keys")
	if err != nil {
		return pluginConfig{}, err
	}
	cfg.GlobalPoisonKeys, err = extractStringSlice(m, "global-poison-keys")
	if err != nil {
		return pluginConfig{}, err
	}

	return cfg, nil
}

// extractStringSlice pulls a []string from a map[string]any entry, tolerating
// the three forms golangci-lint may deliver: []any, []string, or bare string.
func extractStringSlice(m map[string]any, key string) ([]string, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	switch val := v.(type) {
	case []any:
		out := make([]string, 0, len(val))
		for i, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d]: expected string, got %T", key, i, item)
			}
			out = append(out, s)
		}
		return out, nil
	case []string:
		return val, nil
	case string:
		return []string{val}, nil
	default:
		return nil, fmt.Errorf("%s: unsupported type %T", key, v)
	}
}
