// Package usprivacy is the US state privacy laws core (Virginia, Colorado, Connecticut, Texas,
// Oregon and the rest) for Laravel for Go, on the laravel-go-privacy engine: personal and
// sensitive data, the kind of sensitive data and whether a column is sold or used for targeted
// advertising or profiling, typed on each column; the rules of each state law (thresholds,
// deadlines, appeals, sensitive data, universal opt-out, assessments, minors, rights), the
// strictest combination of them, the visitor's state from the request, and the engine keyed with
// US_PRIVACY_HASH_KEY. California has its own suite: laravel-go-ccpa.
//
// Inventory, export, anonymization, retention, the audit log and the consent ledger are the
// engine's: resolve it with privacy.From(ctx).
package usprivacy

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"

	"github.com/jeffersongoncalves/laravel-go-privacy"
)

// DataCategory is a personal data category.
type DataCategory string

const (
	// Personal is information linked or reasonably linkable to an identified or identifiable
	// individual.
	Personal DataCategory = "personal"
	// Sensitive is sensitive data (see SensitiveType): most states require opt-in consent to
	// process it, Utah and Iowa notice and a right to opt out, Maryland only what is strictly
	// necessary.
	Sensitive DataCategory = "sensitive"
)

// SensitiveType is a kind of sensitive data. Every state lists the first nine; the others appear
// in some states only.
type SensitiveType string

const (
	RacialOrEthnicOrigin     SensitiveType = "racial_or_ethnic_origin"
	ReligiousBeliefs         SensitiveType = "religious_beliefs"
	Health                   SensitiveType = "health" // mental or physical health condition or diagnosis
	SexLifeOrOrientation     SensitiveType = "sex_life_or_orientation"
	CitizenshipOrImmigration SensitiveType = "citizenship_or_immigration"
	Genetic                  SensitiveType = "genetic"
	Biometric                SensitiveType = "biometric"   // processed to uniquely identify a person
	KnownChild               SensitiveType = "known_child" // personal data of a known child under 13
	PreciseGeolocation       SensitiveType = "precise_geolocation"
	NationalOrigin           SensitiveType = "national_origin"                 // e.g. OR, DE, MD, NJ
	TransgenderOrNonbinary   SensitiveType = "transgender_or_nonbinary_status" // e.g. OR, DE, MD, NJ, CT
	CrimeVictimStatus        SensitiveType = "crime_victim_status"             // e.g. OR, CT
	FinancialAccount         SensitiveType = "financial_account"               // e.g. NJ, CT
	GovernmentIdentifier     SensitiveType = "government_identifier"           // e.g. CT
	UnionMembership          SensitiveType = "union_membership"                // e.g. NJ, MD
	NeuralData               SensitiveType = "neural_data"                     // e.g. CO, CT, MT
	ConsumerHealth           SensitiveType = "consumer_health"                 // e.g. CT, MD
)

// Details are the US details of a column.
type Details struct {
	// Category: personal (default when empty) or sensitive.
	Category DataCategory
	// SensitiveType also makes the column sensitive data.
	SensitiveType SensitiveType
	Purpose       string
	// Sold: the column is sold.
	Sold bool
	// TargetedAdvertising: the column is used for targeted advertising.
	TargetedAdvertising bool
	// Profiling: the column is used for profiling in furtherance of decisions with legal or
	// similarly significant effects.
	Profiling bool
}

// Describe returns f with the US details (category, sensitive_type, purpose, sold,
// targeted_advertising, profiling) the inventory (privacy:inventory) shows. Empty values are left
// out.
func Describe(f privacy.Field, d Details) privacy.Field {
	details := maps.Clone(f.Details)
	if details == nil {
		details = map[string]string{}
	}
	if d.SensitiveType != "" {
		d.Category = Sensitive
	}
	for k, v := range map[string]string{"category": string(d.Category), "sensitive_type": string(d.SensitiveType), "purpose": d.Purpose} {
		if v != "" {
			details[k] = v
		}
	}
	for k, on := range map[string]bool{"sold": d.Sold, "targeted_advertising": d.TargetedAdvertising, "profiling": d.Profiling} {
		if on {
			details[k] = "true"
		}
	}
	f.Details = details
	return f
}

// SensitiveRule is how a state treats sensitive data, from the least to the most strict.
type SensitiveRule string

const (
	// OptOut is notice and a right to opt out (Utah, Iowa).
	OptOut SensitiveRule = "opt_out"
	// OptIn is consent first.
	OptIn SensitiveRule = "opt_in"
	// StrictlyNecessary is only what is strictly necessary (Maryland).
	StrictlyNecessary SensitiveRule = "strictly_necessary"
)

var strictness = []SensitiveRule{OptOut, OptIn, StrictlyNecessary}

// MinorRule is what a state requires before targeted advertising or sale for known minors.
type MinorRule string

const (
	MinorConsent    MinorRule = "consent"
	MinorProhibited MinorRule = "prohibited"
)

// Thresholds are who a law covers. A controller is covered when any line matches; Revenue, when
// set, must also be exceeded. Zero means the line is not in the law.
type Thresholds struct {
	// AnyConsumer: no count, every controller doing business there (Texas, Nebraska).
	AnyConsumer bool
	// Consumers: personal data of at least this many consumers a year...
	Consumers int
	// ConsumersWithSale: ...or of this many consumers while deriving...
	ConsumersWithSale int
	// SaleRevenueShare: ...at least this % of gross revenue from selling personal data (0 = any
	// revenue or discount).
	SaleRevenueShare float64
	// Revenue is the annual gross revenue in USD that must also be exceeded (Utah, Tennessee).
	Revenue int
	// AnySensitive: covered whenever it processes sensitive data (Connecticut).
	AnySensitive bool
	// AnySale: covered whenever it sells personal data (Connecticut).
	AnySale bool
}

// Controller is your numbers, for StateRules.Applies.
type Controller struct {
	// Consumers whose personal data you process a year.
	Consumers int
	// ConsumersWhileSelling: of those, consumers while you derive revenue from selling personal data.
	ConsumersWhileSelling int
	// SaleRevenueShare is the % of gross revenue from selling personal data.
	SaleRevenueShare float64
	// Revenue is the annual gross revenue in USD.
	Revenue            int
	ProcessesSensitive bool
	Sells              bool
}

// StateRules are the rules of one state law, or the strictest combination of several. Dates are
// UTC midnights.
type StateRules struct {
	Code, Name, Law, Citation string
	Effective                 time.Time
	Thresholds                Thresholds
	// ResponseDays is the deadline to answer a request, extendable once by ExtensionDays.
	ResponseDays, ExtensionDays int
	// AppealDays is the deadline to decide an appeal of a refusal (0 = no appeal).
	AppealDays, AppealExtensionDays int
	Sensitive                       SensitiveRule
	// UniversalOptOut is from when an opt-out preference signal (Global Privacy Control) must be
	// honored (zero = never).
	UniversalOptOut time.Time
	// Assessments: data protection assessments for targeted advertising, sale, profiling,
	// sensitive data.
	Assessments bool
	// MinorAge: known consumers under this age need consent (or a ban) for targeted advertising
	// and sale.
	MinorAge  int
	MinorRule MinorRule
	Rights    []string
}

// InForce reports whether the law is in force on a date.
func (s StateRules) InForce(on time.Time) bool { return !s.Effective.After(on) }

// HasRight reports whether the law grants right (such as "correct").
func (s StateRules) HasRight(right string) bool { return slices.Contains(s.Rights, right) }

// HasAppeals reports whether a refusal can be appealed.
func (s StateRules) HasAppeals() bool { return s.AppealDays > 0 }

// RequiresUniversalOptOut reports whether an opt-out preference signal such as Global Privacy
// Control must be honored on a date.
func (s StateRules) RequiresUniversalOptOut(on time.Time) bool {
	return !s.UniversalOptOut.IsZero() && !s.UniversalOptOut.After(on)
}

// SensitiveNeedsConsent: processing sensitive data needs the consumer's consent first (opt-in or
// strictly necessary).
func (s StateRules) SensitiveNeedsConsent() bool { return s.Sensitive != OptOut }

// Applies reports whether a controller with these numbers is covered. The SBA small business
// exemption of Texas and Nebraska is not checked: they have no count.
func (s StateRules) Applies(c Controller) bool {
	t := s.Thresholds
	if t.Revenue > 0 && c.Revenue <= t.Revenue {
		return false
	}
	if t.AnyConsumer || (t.AnySensitive && c.ProcessesSensitive) || (t.AnySale && c.Sells) {
		return true
	}
	if t.Consumers > 0 && c.Consumers >= t.Consumers {
		return true
	}
	if t.ConsumersWithSale == 0 || c.ConsumersWhileSelling < t.ConsumersWithSale {
		return false
	}
	if t.SaleRevenueShare == 0 {
		return c.SaleRevenueShare > 0
	}
	return c.SaleRevenueShare >= t.SaleRevenueShare
}

// RequestDeadline is the deadline for a request received at received, with the extension when
// extended.
func (s StateRules) RequestDeadline(received time.Time, extended bool) time.Time {
	days := s.ResponseDays
	if extended {
		days += s.ExtensionDays
	}
	return received.AddDate(0, 0, days)
}

// AppealDeadline is the deadline for an appeal received at received; false when the state has no
// appeals.
func (s StateRules) AppealDeadline(received time.Time, extended bool) (time.Time, bool) {
	if !s.HasAppeals() {
		return time.Time{}, false
	}
	days := s.AppealDays
	if extended {
		days += s.AppealExtensionDays
	}
	return received.AddDate(0, 0, days), true
}

// Strictest is the strictest combination: shortest deadlines, appeals with the shortest window,
// consent for sensitive data (strictly necessary if any state says so), universal opt-out
// honored from the earliest date, the highest minor age, every right. False without states.
func Strictest(states []StateRules) (StateRules, bool) {
	if len(states) == 0 {
		return StateRules{}, false
	}
	out := StateRules{
		Code: "US", Law: "Strictest combination of the state laws",
		Effective: states[0].Effective, Thresholds: Thresholds{AnyConsumer: true},
		ResponseDays: states[0].ResponseDays, ExtensionDays: states[0].ExtensionDays,
		Sensitive: OptOut, MinorRule: MinorConsent,
	}
	codes := make([]string, len(states))
	for i, s := range states {
		codes[i] = s.Code
		if s.Effective.Before(out.Effective) {
			out.Effective = s.Effective
		}
		out.ResponseDays = min(out.ResponseDays, s.ResponseDays)
		out.ExtensionDays = min(out.ExtensionDays, s.ExtensionDays)
		if s.HasAppeals() && (!out.HasAppeals() || s.AppealDays < out.AppealDays) {
			out.AppealDays = s.AppealDays
		}
		if slices.Index(strictness, s.Sensitive) > slices.Index(strictness, out.Sensitive) {
			out.Sensitive = s.Sensitive
		}
		if !s.UniversalOptOut.IsZero() && (out.UniversalOptOut.IsZero() || s.UniversalOptOut.Before(out.UniversalOptOut)) {
			out.UniversalOptOut = s.UniversalOptOut
		}
		out.Assessments = out.Assessments || s.Assessments
		out.MinorAge = max(out.MinorAge, s.MinorAge)
		if s.MinorRule == MinorProhibited {
			out.MinorRule = MinorProhibited
		}
		for _, right := range s.Rights {
			if !slices.Contains(out.Rights, right) {
				out.Rights = append(out.Rights, right)
			}
		}
	}
	first := true
	for _, s := range states {
		if s.HasAppeals() && (first || s.AppealExtensionDays < out.AppealExtensionDays) {
			out.AppealExtensionDays, first = s.AppealExtensionDays, false
		}
	}
	out.Name = "Strictest of " + strings.Join(codes, ", ")
	return out, true
}

// Date is a UTC midnight.
func Date(year int, month time.Month, day int) time.Time {
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

var allRights = []string{"access", "correct", "delete", "portability", "opt_out_sale",
	"opt_out_targeted_advertising", "opt_out_profiling"}

func rights(extra ...string) []string { return append(slices.Clone(allRights), extra...) }

func thresholds(consumers, withSale int, share float64) Thresholds {
	return Thresholds{Consumers: consumers, ConsumersWithSale: withSale, SaleRevenueShare: share}
}

// virginia is the Virginia model most states follow; edit changes it.
func virginia(code, name, law, citation string, effective time.Time, t Thresholds, edit ...func(s *StateRules)) StateRules {
	s := StateRules{Code: code, Name: name, Law: law, Citation: citation, Effective: effective, Thresholds: t,
		ResponseDays: 45, ExtensionDays: 45, AppealDays: 60, Sensitive: OptIn, Assessments: true,
		MinorAge: 13, MinorRule: MinorConsent, Rights: rights()}
	for _, e := range edit {
		e(&s)
	}
	return s
}

// DefaultStates are every state law, as compiled in November 2026 from the statutes and the
// attorney general guidance. Laws change: verify with counsel and override what you need in
// Config.States.
func DefaultStates() []StateRules {
	limited := []string{"access", "delete", "portability", "opt_out_sale", "opt_out_targeted_advertising"}
	gpc := func(y int, m time.Month, d int, minorAge int) func(s *StateRules) {
		return func(s *StateRules) {
			s.UniversalOptOut = Date(y, m, d)
			if minorAge > 0 {
				s.MinorAge = minorAge
			}
		}
	}
	return []StateRules{
		virginia("VA", "Virginia", "Virginia Consumer Data Protection Act", "Va. Code §59.1-575 et seq.",
			Date(2023, 1, 1), thresholds(100_000, 25_000, 50)),
		virginia("CO", "Colorado", "Colorado Privacy Act", "C.R.S. §6-1-1301 et seq.",
			Date(2023, 7, 1), thresholds(100_000, 25_000, 0), gpc(2024, 7, 1, 18), func(s *StateRules) {
				s.AppealDays, s.AppealExtensionDays = 45, 60
			}),
		virginia("CT", "Connecticut", "Connecticut Data Privacy Act", "Conn. Gen. Stat. §42-515 et seq.",
			Date(2023, 7, 1), Thresholds{Consumers: 35_000, AnySensitive: true, AnySale: true}, gpc(2025, 1, 1, 18)),
		virginia("UT", "Utah", "Utah Consumer Privacy Act", "Utah Code §13-61-101 et seq.",
			Date(2023, 12, 31), Thresholds{Consumers: 100_000, ConsumersWithSale: 25_000, SaleRevenueShare: 50, Revenue: 25_000_000},
			func(s *StateRules) { s.AppealDays, s.Sensitive, s.Assessments, s.Rights = 0, OptOut, false, limited }),
		virginia("TX", "Texas", "Texas Data Privacy and Security Act", "Tex. Bus. & Com. Code §541.001 et seq.",
			Date(2024, 7, 1), Thresholds{AnyConsumer: true}, gpc(2025, 1, 1, 0)),
		virginia("OR", "Oregon", "Oregon Consumer Privacy Act", "ORS 646A.570 et seq.",
			Date(2024, 7, 1), thresholds(100_000, 25_000, 25), gpc(2026, 1, 1, 16), func(s *StateRules) {
				s.AppealDays, s.AppealExtensionDays, s.Rights = 45, 45, rights("list_third_parties")
			}),
		virginia("MT", "Montana", "Montana Consumer Data Privacy Act", "Mont. Code §30-14-2801 et seq.",
			Date(2024, 10, 1), thresholds(25_000, 15_000, 25), gpc(2025, 1, 1, 18)),
		virginia("IA", "Iowa", "Iowa Consumer Data Protection Act", "Iowa Code ch. 715D",
			Date(2025, 1, 1), thresholds(100_000, 25_000, 50), func(s *StateRules) {
				s.ResponseDays, s.Sensitive, s.Assessments, s.Rights = 90, OptOut, false, limited
			}),
		virginia("DE", "Delaware", "Delaware Personal Data Privacy Act", "6 Del. C. §12D-101 et seq.",
			Date(2025, 1, 1), thresholds(35_000, 10_000, 20), gpc(2026, 1, 1, 18), func(s *StateRules) {
				s.Rights = rights("list_third_parties")
			}),
		virginia("NE", "Nebraska", "Nebraska Data Privacy Act", "Neb. Rev. Stat. §87-1101 et seq.",
			Date(2025, 1, 1), Thresholds{AnyConsumer: true}, gpc(2025, 1, 1, 0)),
		virginia("NH", "New Hampshire", "New Hampshire Privacy Act", "RSA 507-H",
			Date(2025, 1, 1), thresholds(35_000, 10_000, 25), gpc(2025, 1, 1, 16)),
		virginia("NJ", "New Jersey", "New Jersey Data Privacy Act", "N.J.S.A. 56:8-166.4 et seq.",
			Date(2025, 1, 15), thresholds(100_000, 25_000, 0), gpc(2025, 7, 15, 17)),
		virginia("TN", "Tennessee", "Tennessee Information Protection Act", "Tenn. Code §47-18-3201 et seq.",
			Date(2025, 7, 1), Thresholds{Consumers: 175_000, ConsumersWithSale: 25_000, SaleRevenueShare: 50, Revenue: 25_000_000}),
		virginia("MN", "Minnesota", "Minnesota Consumer Data Privacy Act", "Minn. Stat. §325M.10 et seq.",
			Date(2025, 7, 31), thresholds(100_000, 25_000, 25), gpc(2025, 7, 31, 16), func(s *StateRules) {
				s.AppealDays, s.AppealExtensionDays = 45, 60
				s.Rights = rights("list_third_parties", "question_profiling")
			}),
		virginia("MD", "Maryland", "Maryland Online Data Privacy Act", "Md. Code, Com. Law §14-4701 et seq.",
			Date(2025, 10, 1), thresholds(35_000, 10_000, 20), gpc(2025, 10, 1, 18), func(s *StateRules) {
				s.Sensitive, s.MinorRule, s.Rights = StrictlyNecessary, MinorProhibited, rights("list_third_parties")
			}),
		virginia("IN", "Indiana", "Indiana Consumer Data Protection Act", "Ind. Code §24-15",
			Date(2026, 1, 1), thresholds(100_000, 25_000, 50)),
		virginia("KY", "Kentucky", "Kentucky Consumer Data Protection Act", "KRS 367.3611 et seq.",
			Date(2026, 1, 1), thresholds(100_000, 25_000, 50)),
		virginia("RI", "Rhode Island", "Rhode Island Data Transparency and Privacy Protection Act", "R.I. Gen. Laws §6-48.1-1 et seq.",
			Date(2026, 1, 1), thresholds(35_000, 10_000, 20)),
	}
}

// Config is the privacy engine's config plus the state rules.
type Config struct {
	privacy.Config
	// States defaults to DefaultStates.
	States []StateRules
	// UnknownState is the rules for consumers whose state is unknown: "" combines every state in
	// force (Strictest), or a state code. US_PRIVACY_UNKNOWN_STATE (strictest or a code).
	UnknownState string
	// StateHeader holds the visitor's two-letter state code, read only when the CountryHeader says
	// US (Cloudflare's "Add visitor location headers" sends cf-region-code and cf-ipcountry).
	StateHeader, CountryHeader string
	// ResolveState, when set, replaces the headers: it returns the request's state code ("" =
	// unknown).
	ResolveState func(r *http.Request) string
}

// DefaultConfig is every state law, the strictest fallback and Cloudflare's headers.
func DefaultConfig() Config {
	return Config{States: DefaultStates(), StateHeader: "cf-region-code", CountryHeader: "cf-ipcountry"}
}

// Package is the privacy engine with the hash key from US_PRIVACY_HASH_KEY (then
// PRIVACY_HASH_KEY, then APP_KEY), the state rules and us-privacy:states. Register it instead of
// privacy.New.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars. It works unregistered too, with
// the defaults.
func New(configure ...func(cfg *Config)) *Package {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Package{configure: configure, config: cfg}
}

// From resolves the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Register reads US_PRIVACY_HASH_KEY and US_PRIVACY_UNKNOWN_STATE and registers the privacy
// engine (services, migrations, privacy:* commands) and us-privacy:states.
func (p *Package) Register(app *laravel.Registrar) error {
	base := DefaultConfig()
	if code := app.Env().String("US_PRIVACY_UNKNOWN_STATE", ""); code != "strictest" {
		base.UnknownState = code
	}
	key := app.Env().String("US_PRIVACY_HASH_KEY", "")
	cfg := base
	engine := privacy.New(func(pc *privacy.Config) {
		c := base
		c.Config = *pc
		if key != "" {
			c.HashKey = key
		}
		for _, configure := range p.configure {
			configure(&c)
		}
		*pc, cfg = c.Config, c
	})
	if err := engine.Register(app); err != nil {
		return err
	}
	p.config = cfg
	app.Services(p)
	app.Commands(&StatesCommand{})
	return nil
}

// Config is the package config.
func (p *Package) Config() Config { return p.config }

// States are every state law in the config.
func (p *Package) States() []StateRules { return slices.Clone(p.config.States) }

// State is the law of a state (two-letter code, any case); false when the state has none.
func (p *Package) State(code string) (StateRules, bool) {
	i := slices.IndexFunc(p.config.States, func(s StateRules) bool { return strings.EqualFold(s.Code, code) })
	if i < 0 {
		return StateRules{}, false
	}
	return p.config.States[i], true
}

// InForce are the laws in force on a date.
func (p *Package) InForce(on time.Time) []StateRules {
	var out []StateRules
	for _, s := range p.config.States {
		if s.InForce(on) {
			out = append(out, s)
		}
	}
	return out
}

// Strictest is the strictest combination of the laws in force; false when none is.
func (p *Package) Strictest(on time.Time) (StateRules, bool) { return Strictest(p.InForce(on)) }

// RulesFor is the rules for a consumer: their state's law in force; for an unknown state (""),
// the UnknownState fallback; false for a state without a law in force (nothing applies).
func (p *Package) RulesFor(code string, on time.Time) (StateRules, bool) {
	if code == "" {
		if p.config.UnknownState == "" {
			return p.Strictest(on)
		}
		code = p.config.UnknownState
	}
	s, ok := p.State(code)
	if !ok || !s.InForce(on) {
		return StateRules{}, false
	}
	return s, true
}

// StateFromRequest is the visitor's two-letter state code (upper case); "" when unknown or
// outside the US.
func (p *Package) StateFromRequest(r *http.Request) string {
	if p.config.ResolveState != nil {
		return strings.ToUpper(p.config.ResolveState(r))
	}
	region := r.Header.Get(p.config.StateHeader)
	if !strings.EqualFold(r.Header.Get(p.config.CountryHeader), "US") || len(region) != 2 {
		return ""
	}
	for _, c := range region {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return ""
		}
	}
	return strings.ToUpper(region)
}

// RulesForRequest is the rules for the visitor of a request: none outside the US (country header
// set to another country), the state's law when known, the UnknownState fallback otherwise.
func (p *Package) RulesForRequest(r *http.Request, on time.Time) (StateRules, bool) {
	country := strings.ToUpper(r.Header.Get(p.config.CountryHeader))
	if p.config.ResolveState == nil && country != "" && !slices.Contains([]string{"US", "XX", "T1"}, country) {
		return StateRules{}, false
	}
	return p.RulesFor(p.StateFromRequest(r), on)
}

// StatesCommand is us-privacy:states [--consumers=N --consumers-selling=N --sale-share=P
// --revenue=USD --sensitive --sells].
type StatesCommand struct {
	consumers  string
	controller Controller
}

func (*StatesCommand) Name() string { return "us-privacy:states" }
func (*StatesCommand) Description() string {
	return "List the state privacy laws, their deadlines and rules, and which apply to you"
}
func (c *StatesCommand) Flags(flags *flag.FlagSet) {
	flags.StringVar(&c.consumers, "consumers", "", "Consumers whose personal data you process a year, to check which laws apply")
	flags.IntVar(&c.controller.ConsumersWhileSelling, "consumers-selling", 0, "Of those, consumers while you derive revenue from selling personal data")
	flags.Float64Var(&c.controller.SaleRevenueShare, "sale-share", 0, "% of gross revenue from selling personal data")
	flags.IntVar(&c.controller.Revenue, "revenue", 0, "Annual gross revenue in USD")
	flags.BoolVar(&c.controller.ProcessesSensitive, "sensitive", false, "You process sensitive data")
	flags.BoolVar(&c.controller.Sells, "sells", false, "You sell personal data")
}
func (c *StatesCommand) Run(ctx context.Context, out *console.Console) error {
	check := c.consumers != ""
	if check {
		n, err := strconv.Atoi(c.consumers)
		if err != nil {
			return fmt.Errorf("--consumers: %w", err)
		}
		c.controller.Consumers = n
	}
	headers := []string{"State", "Law", "Effective", "Response days", "Appeal days", "Sensitive data", "Universal opt-out", "Assessments"}
	if check {
		headers = append(headers, "Applies")
	}
	today := time.Now().UTC()
	var rows [][]string
	for _, s := range From(ctx).States() {
		effective := s.Effective.Format(time.DateOnly)
		if !s.InForce(today) {
			effective += " (not yet)"
		}
		appeal, gpc := "-", "-"
		if s.HasAppeals() {
			appeal = fmt.Sprintf("%d+%d", s.AppealDays, s.AppealExtensionDays)
		}
		if !s.UniversalOptOut.IsZero() {
			gpc = s.UniversalOptOut.Format(time.DateOnly)
		}
		row := []string{s.Code, s.Law, effective, fmt.Sprintf("%d+%d", s.ResponseDays, s.ExtensionDays), appeal,
			string(s.Sensitive), gpc, yesNo(s.Assessments)}
		if check {
			row = append(row, yesNo(s.Applies(c.controller)))
		}
		rows = append(rows, row)
	}
	out.Table(headers, rows)
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
