package main

import (
	"golang.org/x/tools/go/analysis/singlechecker"

	"github.com/u-health/contextual/analyzer"
)

func main() {
	singlechecker.Main(analyzer.Analyzer)
}
