![Laravel Go US Privacy](banners/laravel-go-us-privacy.png)

# Laravel Go US Privacy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-us-privacy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-us-privacy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-us-privacy?style=flat-square)](LICENSE.md)

US state privacy laws (Virginia, Colorado, Connecticut, Texas, Oregon and the rest) core for [Laravel for Go](https://go.laravel.com): personal and sensitive data, the kind of sensitive data and whether a column is sold or used for targeted advertising or profiling, typed on each column; the rules of each state law (thresholds, deadlines, appeals, sensitive data, universal opt-out, assessments, minors, rights), the strictest combination of them and the visitor's state from the request, on top of the [laravel-go-privacy](https://github.com/jeffersongoncalves/laravel-go-privacy) engine (inventory, export, anonymization, retention, audit log, consent ledger). California has its own suite: [laravel-go-ccpa](https://github.com/jeffersongoncalves/laravel-go-ccpa).

Go port of [jeffersongoncalves/laravel-us-privacy](https://github.com/jeffersongoncalves/laravel-us-privacy).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-us-privacy
```

Register `usprivacy.New` instead of `privacy.New`: it is the same engine (models, purposes, the `privacy_*` migrations and `privacy:*` commands), keyed with `US_PRIVACY_HASH_KEY`, plus the state rules and `us-privacy:states`. `usprivacy.Config` embeds `privacy.Config`.

```go
import (
	"github.com/jeffersongoncalves/laravel-go-privacy"
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
)

laravel.Options{
	Packages: []laravel.Package{usprivacy.New(func(cfg *usprivacy.Config) {
		cfg.Models = []privacy.Model{{Name: "Customer", Table: "customers", Fields: []privacy.Field{
			usprivacy.Describe(privacy.Field{Column: "email"}, usprivacy.Details{Purpose: "billing", Sold: true}),
			usprivacy.Describe(privacy.Field{Column: "location"}, usprivacy.Details{
				SensitiveType: usprivacy.PreciseGeolocation, TargetedAdvertising: true,
			}),
		}}}
	})},
}
```

| Env | Default | |
|---|---|---|
| `US_PRIVACY_HASH_KEY` | `PRIVACY_HASH_KEY`, then `APP_KEY` | Key of the `Hash` strategy's HMAC-SHA256 |
| `US_PRIVACY_UNKNOWN_STATE` | `strictest` | Rules for a consumer whose state is unknown: `strictest` or a state code |

`cfg.States` defaults to `usprivacy.DefaultStates()`: the 18 state laws as compiled in November 2026 (VA, CO, CT, UT, TX, OR, MT, IA, DE, NE, NH, NJ, TN, MN, MD, IN, KY, RI). Laws change: verify with counsel and edit what you need. The visitor's state comes from Cloudflare's `cf-ipcountry` / `cf-region-code` headers (`StateHeader`, `CountryHeader`), or from your own `cfg.ResolveState`.

## Usage

```go
us := usprivacy.From(ctx)
us.State("va")                         // Virginia's rules, true
us.InForce(time.Now())                 // the laws in force
us.Strictest(time.Now())               // their strictest combination (code "US")
us.RulesFor("CO", time.Now())          // a consumer's rules; "" = unknown state (fallback)
us.RulesForRequest(r.Request, time.Now()) // none outside the US, the state's law, or the fallback
us.StateFromRequest(r.Request)         // "CO", "" when unknown

rules.Applies(usprivacy.Controller{Consumers: 120_000}) // thresholds
rules.RequestDeadline(received, false) // 45 days, +45 extended
rules.AppealDeadline(received, false)  // false without appeals (Utah, Iowa)
rules.SensitiveNeedsConsent()          // opt-in or strictly necessary
rules.RequiresUniversalOptOut(today)   // Global Privacy Control
```

```bash
go run . us-privacy:states                       # every law, its deadlines and rules
go run . us-privacy:states --consumers=120000 --sells   # ...and which apply to you
```

Missing values come back as `false` (no such state, no law in force, no appeals) and the engine's failures as `error`.

Differences from the PHP package: columns are declared on a `privacy.Model` (no `#[PersonalData]` attribute or model trait), the state rules are Go values instead of `config/us-privacy.php`, `AppealDays` 0 means no appeals and `Thresholds.AnyConsumer` stands for Texas and Nebraska's "no count".

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
