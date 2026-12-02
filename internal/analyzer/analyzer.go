package analyzer

type Severity string

const (
	SeverityLow    Severity = "LOW"
	SeverityMedium Severity = "MEDIUM"
	SeverityHigh   Severity = "HIGH"
)

type Finding struct {
	Severity       Severity `json:"severity"`
	Rule           string   `json:"rule"`
	Path           string   `json:"path"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
}

type Rule interface {
	Name() string
	Check(entry Entry) *Finding
}

type Analyzer struct {
	rules []Rule
}

func New(rules ...Rule) *Analyzer {
	return &Analyzer{rules: rules}
}

func (a *Analyzer) Analyze(root any) []Finding {
	entries := Walk(root)
	findings := make([]Finding, 0)
	for _, entry := range entries {
		for _, rule := range a.rules {
			if f := rule.Check(entry); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	return findings
}
