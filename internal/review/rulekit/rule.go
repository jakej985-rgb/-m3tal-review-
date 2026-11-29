package rulekit

import "context"

// Rule is the contract implemented by all diff/source review rules.
type Rule interface {
	Name() string
	Check(diff string) []Finding
}

// ContextualRule is implemented by rules that can abort early when the
// provided context is cancelled or its deadline passes.
type ContextualRule interface {
	Rule
	CheckContext(ctx context.Context, diff string) []Finding
}

// WorkingTreeAware is implemented by rules that can switch to working-tree
// source reads for audit mode.
type WorkingTreeAware interface {
	Rule
	EnableWorkingTree()
}

// Runtime carries the per-run context shared by rules.
type Runtime struct {
	RepositoryRoot string
	WorkingTree    bool
}

// EnableWorkingTree switches the rule to read working-tree sources.
func (r *Runtime) EnableWorkingTree() { r.WorkingTree = true }

// ScopeToSandbox retargets the rule's source reads to dir and enables
// working-tree reads. Used by the repair engine so sandbox verification
// analyzes the sandbox copy rather than the real repository. Because it
// mutates the rule, callers must invoke it on a copy.
func (r *Runtime) ScopeToSandbox(dir string) {
	r.RepositoryRoot = dir
	r.WorkingTree = true
}
