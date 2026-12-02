package rules

import "github.com/powood/cfgcheck/internal/analyzer"

func DefaultRules() []analyzer.Rule {
	return []analyzer.Rule{
		DebugRule{},
		PlaintextPasswordRule{},
		WildcardBindRule{},
		DisabledTLSRule{},
		WidePermissionsRule{},
		WeakCryptoRule{},
	}
}
