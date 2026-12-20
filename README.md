# clausegate

Your dependency says MIT. The LICENSE text may say otherwise.
clausegate is a GitHub Action and CLI that gates CI on the bespoke
license clauses an SPDX identifier hides: excluded parties, AI
training and crawl bans, field-of-use and source-available terms,
and metadata that declares a standard license the text does not grant.

![clausegate demo](demo/clausegate-demo.gif)

Real transcript: [demo/transcript.txt](demo/transcript.txt). The
fixtures are synthetic, with fictional party names.

## Why this exists

A new breed of license grants MIT-style rights to everyone except a
named party, and bans crawling, training, and evaluation on top. The
package metadata still reads `MIT`, or a `LicenseRef-*` identifier
that tells your tooling nothing. Anything that trusts the identifier
reports the dependency as clean. clausegate reads the text. It is
built for platform and supply-chain engineers who gate dependency
adoption in CI and need the text checked, not just the identifier.

## Install from source

clausegate is not published to npm yet. Install from source:

```bash
git clone https://github.com/techdevfun/clausegate.git
cd clausegate
npm ci
npm run build
node dist/cli.js scan /path/to/your/tree
```

Node 20 or newer. Zero runtime dependencies, fully offline, no
credentials, no network calls in product code.

## Use

```bash
# Scan a tree (verdict CLEAR 0, EXCLUDED 1, REVIEW 2)
node dist/cli.js scan ./vendor/some-dependency

# Are we the excluded party?
node dist/cli.js scan . --party "Your Company"

# Reports for CI
node dist/cli.js scan . --json > clausegate-report.json
node dist/cli.js scan . --sarif clausegate.sarif --summary summary.md

# Fail only on exclusions, or only report
node dist/cli.js scan . --fail-on excluded
node dist/cli.js scan . --fail-on never

# Regression gate against a saved baseline report
node dist/cli.js diff . --baseline clausegate-report.json

# Guidance and policy scaffold
node dist/cli.js explain excluded-party
node dist/cli.js playbook .
node dist/cli.js init .
```

Scanning this repository itself needs `--exclude examples,test,demo`,
because the examples intentionally contain exclusion clauses.

### GitHub Action

```yaml
- uses: techdevfun/clausegate@main
  with:
    path: .
    fail-on: review
    party: "Your Company"
    sarif: clausegate.sarif
```

The composite action builds from source, writes a markdown step
summary, and exits with the gate verdict.

## What it catches

| Rule                                                                                 | Verdict  |
| ------------------------------------------------------------------------------------ | -------- |
| `excluded-party` - a named party the grant does not cover                            | EXCLUDED |
| `licenseref` - non-standard `LicenseRef-*` identifier                                | REVIEW   |
| `ai-training-ban` - training, fine-tuning, distillation, text-and-data-mining limits | REVIEW   |
| `crawl-ban` - crawling, scraping, harvesting limits                                  | REVIEW   |
| `field-of-use`, `noncommercial`, `no-competing-use`                                  | REVIEW   |
| `source-available` - BUSL, Elastic License, Commons Clause, SSPL                     | REVIEW   |
| `mismatch` - metadata declares MIT/Apache, the text restricts more                   | REVIEW   |
| `missing-license` - no license file, reported UNKNOWN, never CLEAR                   | REVIEW   |

Every finding carries `file:line` and a short verbatim excerpt.
Patterns are verb frames (a prohibition or exclusion frame plus
its object: a named party, training/AI/crawl activity, commercial
use, a field of use, a SaaS or network-availability object),
matched per sentence, so a clause wrapped
over four or more lines is still caught and reported at the line
it starts on. Full verbatim MIT, Apache-2.0 (including the
patent-termination clause), BSD-2-Clause, GPL-2.0, GPL-3.0,
LGPL-2.1, LGPL-3.0, MPL-2.0, and CC0-1.0 texts stay CLEAR; the
complete license texts are pinned as fixtures in
`test/fixtures/licenses/` and scanned by the test suite. The prohibition frame is shared across rules: modal-not, the
covenant frame ("you agree/covenant/undertake not to train, crawl,
or use commercially"), the negated-permit frame ("this license
does not permit/allow/authorize commercial use", "nothing herein
permits crawling"), and refrain-from all combine with each rule's
object, alongside passive field frames ("may only be used by
students", "only enrolled students are licensed to use ...",
"use of this software is confined/limited to ..."), personnel and
compound excluded subjects ("use by employees of X is prohibited",
"X and its affiliates/subsidiaries are ineligible ..."),
business/commercial-entity and monetization bans ("business use
is prohibited", "commercial entities may not use ...", "you may
not earn revenue from ...", "may not use for financial gain",
"may not exploit this software commercially"), indirect-use
exclusions ("may not be used by or on behalf of X", "use on
behalf of X is prohibited", "no person may use ... on behalf of
X", "rights under this license do not extend to X", "this
license is void as to X"), SaaS and network-availability bans
("offering this software as a SaaS product is prohibited", "you
may not make this software / its functionality available to
third parties over a network", "you may not provide access over
the internet", "making it available as a hosted/managed service
is prohibited"), hosted/third-party/production bans in either word order
("you may not operate/run this software as a hosted service",
"you may not provide hosted services using this software",
"you may not provide services to third parties", "you may
not allow/permit third-party access", "production/hosted use
of this software is prohibited", "you may not use this
software in a production environment", "deploy/operate for
third parties"), beneficiary and hosting/deployment-noun bans
("you may not deploy/host/operate this software for
customers/others", "hosting this software for others is
prohibited", "deployment for third parties is prohibited",
"commercial hosting / hosted deployment / hosting of this
software is prohibited", "you may not offer this software on
a hosted basis", "offering this software to the public over
the internet is prohibited", "you may not make this software
available to customers / provide access to customers"),
beneficiary-services, service-bureau, cloud, remote-access and
external-user bans ("you may not use this software to provide
services to customers/others", "providing services to others is
prohibited", "service bureau use is prohibited", "you may not
operate this software as a service bureau", "use to offer a
cloud service is prohibited", "you may not make this software
available through a cloud platform", "you may not host/deploy
this software in the cloud", "remote access by third
parties/customers is prohibited", "you may not provide/allow
remote access", "hosting/deploying for external users is
prohibited", "external users may not access a hosted instance",
"access by external users is prohibited", "you may not
distribute this software as a hosted product"),
Elastic/SSPL service-object bans ("you may not make this
software available as a service / as a hosted service",
"making it available as a service is prohibited", "this
software may not be used to provide a hosted service to
others", "you may not run/operate/host/deploy this software
on behalf of third parties/customers", "offering this
software for use by third parties is prohibited", "you may
not offer/provide hosted access", "hosted access by third
parties is prohibited", "you may not provide third parties
with access", "you may not allow third parties to interact
with this software over a network", "third parties may not
interact over a network / users over the internet", "you may
not use/deploy this software in a multi-tenant environment/
configuration", "multi-tenant use is prohibited"),
internal-only and external-use field limits ("you may only
use this software internally", "use only internally",
"internal use only", "external use is prohibited", "this
software may not be used outside your organization", "use
outside your company is prohibited"; field-of-use, the same
verdict as internal use only), modal-frame commercial and
field bans ("you may not use this software in a commercial
setting", "you may only use this software for personal
purposes", "you may not commercially exploit this software",
"you may not exploit this software for commercial gain",
"you may not use this software for surveillance purposes /
for gambling"),
passive commercial-class and field-purpose
bans ("this software may not be used by for-profit/commercial
entities", "use for military purposes is prohibited"),
noncommercial class-noun bans ("use by
companies/businesses/enterprises is prohibited",
"enterprise/corporate use of this software is prohibited",
"use in a business is prohibited", "commercial deployment of
this software is prohibited", "use in connection with any
commercial activity is prohibited", "use for any commercial
activity is prohibited", "profit-making use is prohibited",
"corporate/enterprise customers may not use this software",
"use within a company/an enterprise is prohibited", "use
inside a business is prohibited"; a class subject such as
"businesses are not allowed to use this software" is REVIEW
noncommercial, not an excluded named party),
industry/systems field bans ("use in the financial services /
healthcare / defense industry is prohibited", "use in weapons/
military systems is prohibited"), substitute/competitive bans
("use to build a substitute product / create a substitute
service is prohibited", "offering a directly competitive
offering is prohibited"),
excluded no-rights synonyms ("X acquires/obtains/holds no
rights under this license", "X is granted no rights", "no
rights are acquired by X", "rights are withheld from X",
"X shall have no right to use this software", "X may not
benefit from this software/license"),
embed-in-commercial-product, selling-access and
charging-for-services bans, automated-extraction crawl bans,
standalone data-mining bans, bare subscription,
payment-noun
("production/hosted use requires payment/a fee/a paid plan") and
deploy-to-production gates, third-party hosted-service and
rival/competitor bans, and sell/charge bans. A benign SaaS or
network mention ("you may offer it as SaaS", deployment docs), a
permission ("you may operate this software as a hosted service",
"production use is permitted", "third-party access is
permitted", "this software may be used by for-profit entities",
"you may use this software for military purposes",
"companies may use this software", "you may deploy this
software for customers", "you may provide services to
customers", "service bureau use is permitted / not
prohibited", "you may host this software in the cloud",
"remote access is permitted", "external users may access a
hosted instance", "corporate customers may use this
software", "use within a company is permitted", "you may
make this software available as a service", "you may run
this software on behalf of customers", "hosted access is
permitted", "users may interact over the internet",
"designed for multi-tenant use", "internal and external use
is permitted", "use outside your company is permitted") has
no prohibition frame and stays CLEAR. Standard
clauses and benign double negations ("nothing in this license
prohibits/forbids ...", "does not forbid ...", "there is no
prohibition/ban/restriction on crawling ...", "training/crawling/
commercial use is not prohibited", "not confined/
restricted to academic use") and explicit permissions ("you may build
products that compete with us") are stripped at clause level, so a bespoke
restriction sharing a line or paragraph with "AS IS" or warranty
language is still reported, and a trademark carve-out is not
mistaken for an excluded party.
Full rule reference: [docs/rules.md](docs/rules.md).

Allowlist entries in `clausegate.json` suppress a finding only with
a named owner, a real calendar expiry date, and a rationale.
Expired or invalid entries raise REVIEW again instead of waiving
forever.

## Where rivals beat us

- ScanCode Toolkit identifies licenses from a huge text database and
  emits SPDX and CycloneDX. clausegate knows a dozen bespoke clause
  shapes and nothing else. For a full license inventory, use it.
- FOSSA and Snyk offer hosted policy workflows, snippet matching,
  dashboards, and ecosystem coverage clausegate does not attempt.
  They also need your code or dependency graph in their cloud and a
  paid plan; clausegate runs offline on local files in seconds.
- clausegate is a narrow CI gate for the clauses identifiers hide,
  meant to sit next to those tools, not replace them.

## Honest limits

- Pattern-based: a bespoke clause worded in a way no pattern knows
  will be missed. CLEAR means no known clause matched, not that
  counsel approved the license.
- Not legal advice. Findings quote the text so a human can decide.
- Local files only: it does not fetch registries, resolve dependency
  graphs, or read licenses inside archives and binaries.
- `.git`, `node_modules`, `dist`, and `vendor` are skipped by
  default, so a restriction that only lives in a vendored or
  installed dependency is not seen. Add more skips with
  `--exclude a,b`, or scan a default-skipped directory anyway with
  `--include vendor` (also `node_modules`, `dist`, `.git`). To gate
  a dependency, scan its own directory or include it explicitly.
- Manifest parsing covers `package.json`, `pyproject.toml`, and
  `Cargo.toml` license fields. Other ecosystems are read through
  their license files only.

## Roadmap

- Publish to npm so the CLI installs without a clone.
- More manifest formats (Go modules, NuGet, Maven) for mismatch checks.
- CycloneDX output next to SARIF.
- Pattern pack for evaluation and benchmarking restrictions.

## License

MIT. See [LICENSE](LICENSE).
