package usprivacy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	"github.com/jeffersongoncalves/laravel-go-us-privacy"
)

func newApp(t *testing.T, unknown string) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{usprivacy.New(func(cfg *usprivacy.Config) {
			cfg.Models = []privacy.Model{{Name: "Customer", Table: "customers", Fields: []privacy.Field{
				usprivacy.Describe(privacy.Field{Column: "email"}, usprivacy.Details{Purpose: "billing", Sold: true}),
				usprivacy.Describe(privacy.Field{Column: "location", Anonymize: privacy.Hash},
					usprivacy.Details{SensitiveType: usprivacy.PreciseGeolocation, TargetedAdvertising: true}),
			}}}
		})},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":                  "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL":             "sqlite::memory:",
		"US_PRIVACY_HASH_KEY":      "us-secret",
		"US_PRIVACY_UNKNOWN_STATE": unknown,
	}), laraveltest.RefreshDatabase)
}

func rules(code string) usprivacy.StateRules {
	s, _ := usprivacy.New().State(code)
	return s
}

func TestThresholdsAndDeadlines(t *testing.T) {
	va := rules("VA")
	if !va.Applies(usprivacy.Controller{Consumers: 100_000}) {
		t.Error("VA 100k")
	}
	if va.Applies(usprivacy.Controller{Consumers: 30_000, ConsumersWhileSelling: 30_000, SaleRevenueShare: 10}) {
		t.Error("VA below share")
	}
	if !rules("CO").Applies(usprivacy.Controller{ConsumersWhileSelling: 30_000, SaleRevenueShare: 0.5}) {
		t.Error("CO: any revenue from sale")
	}
	if !rules("CT").Applies(usprivacy.Controller{Sells: true}) {
		t.Error("CT: any sale")
	}
	if !rules("TX").Applies(usprivacy.Controller{}) {
		t.Error("TX: no count")
	}
	if rules("UT").Applies(usprivacy.Controller{Consumers: 500_000, Revenue: 10_000_000}) {
		t.Error("UT: revenue threshold")
	}

	received := usprivacy.Date(2026, 1, 1)
	if got := va.RequestDeadline(received, true); !got.Equal(usprivacy.Date(2026, 4, 1)) {
		t.Errorf("VA deadline = %v", got)
	}
	if _, ok := rules("UT").AppealDeadline(received, false); ok {
		t.Error("UT has no appeals")
	}
	if rules("IA").SensitiveNeedsConsent() {
		t.Error("IA opt-out")
	}
	if !rules("CO").RequiresUniversalOptOut(usprivacy.Date(2024, 7, 1)) || va.RequiresUniversalOptOut(usprivacy.Date(2026, 1, 1)) {
		t.Error("universal opt-out")
	}

	all, ok := usprivacy.Strictest(usprivacy.DefaultStates())
	if !ok || all.ResponseDays != 45 || all.AppealDays != 45 || all.Sensitive != usprivacy.StrictlyNecessary ||
		all.MinorAge != 18 || all.MinorRule != usprivacy.MinorProhibited || !all.UniversalOptOut.Equal(usprivacy.Date(2024, 7, 1)) ||
		!all.HasRight("question_profiling") || !all.Applies(usprivacy.Controller{}) {
		t.Errorf("strictest = %+v", all)
	}
	if _, ok := usprivacy.Strictest(nil); ok {
		t.Error("strictest of none")
	}
}

func TestStatesFromConfigAndRequests(t *testing.T) {
	client := newApp(t, "strictest")
	ctx := client.Context()
	rows := privacy.From(ctx).Inventory()
	if rows[0]["sold"] != "true" || rows[0]["purpose"] != "billing" || rows[1]["category"] != "sensitive" ||
		rows[1]["sensitive_type"] != "precise_geolocation" || rows[1]["targeted_advertising"] != "true" {
		t.Errorf("inventory = %v", rows)
	}

	us := usprivacy.From(ctx)
	on := usprivacy.Date(2025, 1, 1)
	if n := len(us.InForce(on)); n != 11 {
		t.Errorf("in force = %d, New Jersey starts on January 15", n)
	}
	if s, ok := us.State("va"); !ok || s.Name != "Virginia" {
		t.Error("state va")
	}
	if _, ok := us.RulesFor("IN", on); ok {
		t.Error("IN not yet in force")
	}
	if _, ok := us.RulesFor("CA", on); ok {
		t.Error("no state law in CA here")
	}
	if got, _ := us.RulesFor("", on); got.Code != "US" {
		t.Errorf("unknown = %v", got.Code)
	}

	visitor := request(map[string]string{"cf-ipcountry": "US", "cf-region-code": "co"})
	if us.StateFromRequest(visitor) != "CO" {
		t.Error("state from request")
	}
	if got, ok := us.RulesForRequest(visitor, on); !ok || got.Code != "CO" {
		t.Error("rules for CO visitor")
	}
	if _, ok := us.RulesForRequest(request(map[string]string{"cf-ipcountry": "BR", "cf-region-code": "SP"}), on); ok {
		t.Error("abroad")
	}
	if got, ok := us.RulesForRequest(request(map[string]string{"cf-ipcountry": "XX"}), on); !ok || got.Code != "US" {
		t.Error("unknown country")
	}

	client.Command("us-privacy:states --consumers=200000").AssertSuccessful().
		AssertOutputContains("Virginia Consumer Data Protection Act").AssertOutputContains("Applies")
}

func TestHashKeyAndUnknownStateFallback(t *testing.T) {
	ctx := newApp(t, "VA").Context()
	if got, _ := usprivacy.From(ctx).RulesFor("", usprivacy.Date(2025, 1, 1)); got.Code != "VA" {
		t.Errorf("fallback = %v", got.Code)
	}
	if usprivacy.From(ctx).Config().HashKey != "us-secret" {
		t.Error("US_PRIVACY_HASH_KEY")
	}
	if !anonymized(t, ctx) {
		t.Error("hash with US_PRIVACY_HASH_KEY")
	}
}

func anonymized(t *testing.T, ctx context.Context) bool {
	t.Helper()
	if err := schema.Create(ctx, "customers", func(t *schema.Blueprint) {
		t.ID()
		t.String("email").Nullable()
		t.String("location").Nullable()
	}); err != nil {
		t.Fatal(err)
	}
	id, err := db.Table("customers").InsertGetID(ctx, db.Values{"location": "40.7,-74.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := privacy.From(ctx).Anonymize(ctx, "Customer", id); err != nil {
		t.Fatal(err)
	}
	got, err := db.Table("customers").Where("id", "=", id).Pluck[string](ctx, "location")
	return err == nil && len(got) == 1 && got[0] == privacy.Hash.Apply("40.7,-74.0", "us-secret")
}

func request(headers map[string]string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}
