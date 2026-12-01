package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
	reviewlanguage "github.com/jakej985-rgb/m3tal-review/internal/review/language"
)

// userConfig holds repository-independent defaults from
// $XDG_CONFIG_HOME/m3tal-review/config.json (or ~/.config/...). CLI flags
// always override these values.
type userConfig struct {
	Profile           string             `json:"profile,omitempty"`
	FailOn            string             `json:"fail_on,omitempty"`
	Format            string             `json:"format,omitempty"`
	Only              []string           `json:"only,omitempty"`
	Skip              []string           `json:"skip,omitempty"`
	Degraded          bool               `json:"degraded,omitempty"`
	ToolPaths         map[string]string  `json:"tool_paths,omitempty"`
	Tools             map[string]string  `json:"tools,omitempty"`
	Framework         []string           `json:"framework,omitempty"`
	RulesFile         string             `json:"rules,omitempty"`
	LanguageOverrides map[string]string  `json:"language_overrides,omitempty"`
	Lint              *review.LintConfig `json:"lint,omitempty"`
	PluginDir         string             `json:"plugin_dir,omitempty"`
	// PluginAllowSHA256 lists SHA-256 hashes (hex) of repository-local plugin
	// executables the user trusts. Repo plugins require --allow-repo-plugins
	// plus a matching hash here.
	PluginAllowSHA256 []string `json:"plugin_allow_sha256,omitempty"`
	// Semantic configures the opt-in semantic analysis pipeline
	// (internal/analysis/pipeline). Disabled unless enabled=true or
	// --semantic is passed; see docs/semantic-pipeline.md.
	Semantic *semanticUserConfig `json:"semantic,omitempty"`
}

func userConfigDir() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "m3tal-review"), nil
}

func userConfigPath() (string, error) {
	dir, err := userConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// defaultPluginDir is the trusted plugin directory inside the user config
// directory. Unlike <repo>/.m3tal-review/plugins, files here are installed by
// the user, not by the repository being reviewed.
func defaultPluginDir() string {
	dir, err := userConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "plugins")
}

// reviewPluginDir resolves the plugin directory for a run: an explicit
// --plugin-dir or config plugin_dir wins, otherwise the trusted user config
// plugins directory is used. The repository's own .m3tal-review/plugins is
// never used unless AllowRepoPlugins is set.
func reviewPluginDir(configured string) string {
	if configured != "" {
		return configured
	}
	return defaultPluginDir()
}

func loadUserConfig() (userConfig, error) {
	path, err := userConfigPath()
	if err != nil {
		return userConfig{}, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return userConfig{}, nil
	}
	if err != nil {
		return userConfig{}, fmt.Errorf("read config: %w", err)
	}
	if len(data) > 1<<20 {
		return userConfig{}, fmt.Errorf("config exceeds 1 MiB")
	}
	var cfg userConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return userConfig{}, fmt.Errorf("decode %s: %w", path, err)
	}
	switch cfg.Profile {
	case "", "fast", "full", "security", "slop", "ci":
	default:
		return userConfig{}, fmt.Errorf("invalid config profile %q", cfg.Profile)
	}
	switch cfg.Format {
	case "", "text", "sarif", "github", "github-pr", "json", "junit", "codeclimate", "jsonl", "html":
	default:
		return userConfig{}, fmt.Errorf("invalid config format %q", cfg.Format)
	}
	if cfg.FailOn != "" && !validSeverityName(cfg.FailOn) {
		return userConfig{}, fmt.Errorf("invalid config fail_on %q", cfg.FailOn)
	}
	return cfg, nil
}

// applyUserConfig fills review options the user did not explicitly set.
func applyUserConfig(options *reviewOptions, cfg userConfig) error {
	if !options.seen["--profile"] && cfg.Profile != "" {
		options.Profile = cfg.Profile
	}
	if !options.seen["--fail-on"] && cfg.FailOn != "" {
		options.FailOn = cfg.FailOn
	}
	if !options.seen["--format"] && cfg.Format != "" {
		options.Format = cfg.Format
	}
	if !options.seen["--only"] && len(cfg.Only) > 0 {
		options.Only = cfg.Only
	}
	if len(cfg.Skip) > 0 {
		options.Skip = append(cfg.Skip, options.Skip...)
	}
	if !options.seen["--degraded"] && cfg.Degraded {
		options.Degraded = true
	}
	if options.ToolPaths == nil {
		options.ToolPaths = make(map[string]string)
	}
	for k, v := range cfg.ToolPaths {
		if options.ToolPaths[k] == "" {
			options.ToolPaths[k] = v
		}
	}
	for k, v := range cfg.Tools {
		if options.ToolPaths[k] == "" {
			options.ToolPaths[k] = v
		}
	}
	if !options.seen["--framework"] && len(cfg.Framework) > 0 {
		options.Framework = cfg.Framework
	}
	if !options.seen["--rules"] && cfg.RulesFile != "" {
		options.RulesFile = cfg.RulesFile
	}
	if !options.seen["--plugin-dir"] && cfg.PluginDir != "" {
		options.PluginDir = cfg.PluginDir
	}
	return applySemanticUserConfig(&options.Semantic, cfg.Semantic, options.seen)
}

// applyUserConfigAudit fills audit options the user did not explicitly set.
func applyUserConfigAudit(options *auditOptions, cfg userConfig) error {
	// audit only supports fast|full profiles; review-only profiles are ignored.
	if !options.seen["--profile"] && (cfg.Profile == "fast" || cfg.Profile == "full") {
		options.Profile = cfg.Profile
	}
	if !options.seen["--fail-on"] && cfg.FailOn != "" {
		options.FailOn = cfg.FailOn
	}
	if !options.seen["--format"] && cfg.Format != "" {
		options.Format = cfg.Format
	}
	if !options.seen["--only"] && len(cfg.Only) > 0 {
		options.Only = cfg.Only
	}
	if len(cfg.Skip) > 0 {
		options.Skip = append(cfg.Skip, options.Skip...)
	}
	if !options.seen["--degraded"] && cfg.Degraded {
		options.Degraded = true
	}
	if options.ToolPaths == nil {
		options.ToolPaths = make(map[string]string)
	}
	for k, v := range cfg.ToolPaths {
		if options.ToolPaths[k] == "" {
			options.ToolPaths[k] = v
		}
	}
	for k, v := range cfg.Tools {
		if options.ToolPaths[k] == "" {
			options.ToolPaths[k] = v
		}
	}
	if !options.seen["--framework"] && len(cfg.Framework) > 0 {
		options.Framework = cfg.Framework
	}
	if !options.seen["--rules"] && cfg.RulesFile != "" {
		options.RulesFile = cfg.RulesFile
	}
	if !options.seen["--plugin-dir"] && cfg.PluginDir != "" {
		options.PluginDir = cfg.PluginDir
	}
	return applySemanticUserConfig(&options.Semantic, cfg.Semantic, options.seen)
}

// loadLanguageOverrides loads language_overrides from user config, repo config
// (.m3tal-review-config.json), and policy (.m3tal-review-policy.json), with
// later sources taking precedence. Detection and planning use the returned map;
// the legacy review language checker is updated separately by
// initLanguageOverrides.
func loadLanguageOverrides(repositoryRoot string) map[string]string {
	overrides := make(map[string]string)

	// 1. User config
	if uCfg, err := loadUserConfig(); err == nil {
		for k, v := range uCfg.LanguageOverrides {
			overrides[k] = v
		}
	}

	// 2. Repo config (.m3tal-review-config.json)
	if repositoryRoot != "" {
		cfgPath := filepath.Join(repositoryRoot, ".m3tal-review-config.json")
		if data, err := os.ReadFile(cfgPath); err == nil {
			var raw struct {
				LanguageOverrides map[string]string `json:"language_overrides"`
			}
			if err := json.Unmarshal(data, &raw); err == nil {
				for k, v := range raw.LanguageOverrides {
					overrides[k] = v
				}
			}
		}

		// 3. Policy (.m3tal-review-policy.json)
		if policyOverrides, err := review.ReadLanguageOverridesConfig(repositoryRoot, true); err == nil {
			for k, v := range policyOverrides {
				overrides[k] = v
			}
		}
	}

	return overrides
}

// initLanguageOverrides registers the same overrides with the legacy review
// language checker used by the review and audit pipelines.
func initLanguageOverrides(repositoryRoot string) {
	reviewlanguage.SetDefaultOverrides(loadLanguageOverrides(repositoryRoot))
}
