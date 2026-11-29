package review

import "github.com/jakej985-rgb/m3tal-review/internal/review/rulekit"

func readRuleSource(repositoryRoot, file string, workingTree bool) ([]byte, error) {
	return rulekit.ReadRuleSource(repositoryRoot, file, workingTree)
}

func indexStamp(repositoryRoot string) string {
	return rulekit.IndexStamp(repositoryRoot)
}

func fullSourceBlock(file string, source []byte, addedLines []int) diffSourceBlock {
	return fromRulekitBlock(rulekit.FullSourceBlock(file, source, addedLines))
}
