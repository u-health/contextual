package main

import (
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

func init() {
	register.Plugin("contextual", func(conf any) (register.LinterPlugin, error) {
		return plugin{list: []*analysis.Analyzer{analyzer.Analyzer}}, nil
	})
}
