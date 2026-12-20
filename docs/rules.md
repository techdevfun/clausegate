# Rules

Every finding carries the file, the line, and a short verbatim
excerpt. Run `node dist/cli.js explain <rule>` for the same guidance
in the terminal.

| Rule                | Severity | What it catches                                                           |
| ------------------- | -------- | ------------------------------------------------------------------------- |
| `excluded-party`    | EXCLUDED | A named party the grant does not cover                                    |
| `licenseref`        | REVIEW   | A non-standard `LicenseRef-*` identifier                                  |
| `ai-training-ban`   | REVIEW   | Training, fine-tuning, distillation, or text-and-data-mining restrictions |
| `crawl-ban`         | REVIEW   | Crawling, scraping, or harvesting restrictions                            |
| `field-of-use`      | REVIEW   | Grants limited to a field, purpose, or user class                         |
| `noncommercial`     | REVIEW   | Commercial use restricted or prohibited                                   |
| `no-competing-use`  | REVIEW   | Competing products or services barred                                     |
| `source-available`  | REVIEW   | BUSL, Elastic License, Commons Clause, SSPL, source-available terms       |
| `mismatch`          | REVIEW   | Metadata declares a standard SPDX license, the text restricts more        |
| `missing-license`   | REVIEW   | No license file found; verdict UNKNOWN, never guessed CLEAR               |
| `expired-allowlist` | REVIEW   | An allow entry past its expiry                                            |
| `invalid-allowlist` | REVIEW   | An allow entry missing owner, expiry, or rationale                        |

## Verdicts and exit codes

- `CLEAR` exits 0: no bespoke clause matched.
- `EXCLUDED` exits 1: a named party is excluded.
- `REVIEW` exits 2: restrictions, mismatch, or unknown state.

`--fail-on excluded` lets REVIEW pass. `--fail-on never` only
reports. The default is `--fail-on review`.

## Policy file

`clausegate.json` at the scan root (or `--policy <file>`) holds allow
entries. An entry suppresses a finding only when it names the rule
and carries an `owner`, a real calendar `expiry` date
(`YYYY-MM-DD`; `9999-99-99` is invalid), and a `rationale`. Expired
or incomplete entries suppress nothing and raise their own REVIEW
finding. Scaffold one with `node dist/cli.js init`.

```json
{
  "allow": [
    {
      "rule": "ai-training-ban",
      "file": "LICENSE",
      "owner": "legal-reviewer",
      "expiry": "2027-06-01",
      "rationale": "dependency kept out of training corpora, ticket LEGAL-123"
    }
  ]
}
```

## What is scanned

License-like files (`LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`)
and manifests (`package.json`, `pyproject.toml`, `Cargo.toml`) in
the tree. `.git`, `node_modules`, `dist`, and `vendor` are skipped
by default; add more with `--exclude a,b`, or scan a
default-skipped directory anyway with `--include vendor` (also
`node_modules`, `dist`, `.git`). Symlinks are not followed. Files
over 1 MB are skipped. Unknown flags are a usage error (exit 2),
never silently ignored.

Patterns are verb frames, not sentence templates: a prohibition
or exclusion frame combined with its object (a named party,
training/AI/crawl activity, commercial use, a field of use), in
either word order. Excluded-party frames include the party as
sentence subject ("X is not eligible to use ...", "X is denied a
license ...", "X shall receive no rights ...", "X may not use
...", "use by X is prohibited/unlicensed", "the following parties
are not licensed/denied a license: X", "not permitted users: X")
and as object ("this license does not cover X", "licensed to all
users other than X", "X shall not be a licensee", "X may not
exercise any rights under this license", "X has no right to use
...", "the following entities shall not use this software: X").
The subject may be compound ("X and its affiliates/subsidiaries/
parents are ineligible/denied/excluded/not licensed ...", every
subject predicate) or the party's personnel ("use/access by
employees/staff/personnel/contractors/agents of X is prohibited/
not permitted", "employees of X are not licensed to use ...");
the extracted party is always the original name X. Bare list
frames ("the following may not use this software: X"), "no
licence is extended to X", and "X is not within the scope of this
license" are the same exclusion in other words. The indirect-use
frame names the party after a preposition instead of in the
subject slot: "may/shall not be used by or on behalf of X", "use/
access on behalf of X is prohibited/not permitted", "no person/
party may use ... on behalf of X", "for the benefit of X", the
covenant and negated-permit forms of the same, and "X may not use
this software through a third party"; the extracted party is the
one after the preposition, even when another name is the subject.
The rights-subject form ("rights under this license do/shall not
extend to X", "the rights granted herein do not extend/cover X",
"no rights herein extend to X") and the void form ("this license
is void as to X", "shall be void with respect to X", "null and
void in respect of X") are the same exclusion; "is not void as
to X" affirms the grant and stays CLEAR. The no-rights verb
synonyms are the same frame ("X acquires/obtains/holds/gains/
gets/takes no rights under this license", "X is granted no
rights", "no rights are acquired/obtained by X", "all
rights are withheld from X", "rights under this license
are withheld from X", "X shall/will have no right to use
this software", "X may not benefit from this software/
license"); a
trademark-only carve-out ("X acquires no rights in the
trademarks ...") stays CLEAR. A competitor
class is not a named party: "direct competitors may not use this
software" flags `no-competing-use` REVIEW, not `excluded-party`.
The prohibition frame is shared across every rule instead of
being a per-rule verb list: modal-not, not-permitted/allowed/
authorized, the covenant frame ("you agree/covenant/undertake/
promise not to train/crawl/use commercially/compete ..."), the
negated-permit frame ("this license does not permit/allow/
authorize commercial use", "nothing herein permits crawling"),
and refrain-from ("shall refrain from training ...") all combine
with each rule's object. Field-of-use frames cover "restricted
to <field/institution>", "use of this software is confined/
limited/restricted to <field>" (the negated "not confined to"
is a permission and is stripped), "solely/only for <purpose>",
"only <user class> may use ...", the passive "only enrolled
students/teachers are licensed/permitted/allowed to use ..." and
"may/can only be used by/for ...", "permitted use: research
only", "covers research and nothing else", government/classroom
class bans, field-purpose bans in any word order ("you may not
use this software for military purposes", "this software may
not be used for military purposes", "use for military
purposes / in military applications is prohibited"; a
permission stays CLEAR), industry/systems field bans ("use in
the financial services / healthcare / defense industry is
prohibited", "use in weapons/military systems is prohibited";
the industry list is open-ended, so the frame is the ban plus
the industry noun), surveillance/gambling field bans ("you
may not use this software for surveillance purposes / for
gambling"; the sector list is deliberately short), the
personal-purposes-only modal ("you may only use this
software for personal purposes"), "only within your
organization", "internal business purposes only", and the
internal-only / external-use frame in every word order
("you may only use this software internally", "use only
internally", "internal use only", "external use is
prohibited", "this software may not be used outside your
organization", "use outside your company is prohibited";
field-of-use, the same verdict as internal use only, while
"internal and external use is permitted" and "use outside
your company is permitted" stay CLEAR); noncommercial frames cover commercial
exploitation, business use/purposes bans, commercial entities/
users/organizations as banned subject, monetization and
earn/generate-revenue/profit bans, financial-gain bans ("may not
use for financial gain") and the exploit-commercially verb form
("may not exploit this software commercially", "commercially
exploiting this software is prohibited"), the modal-frame
twins of the noun frames ("you may not use this software in
a commercial setting", "you may not commercially exploit
this software", "you may not exploit this software for
commercial gain"), use in a commercial product/
setting/context, the passive commercial-class frame ("this
software may not be used by for-profit/commercial entities/
organizations", "use by for-profit companies is prohibited";
"may be used by for-profit entities" stays CLEAR),
the class-noun frame ("use by companies/businesses/
enterprises/corporations is prohibited", "this software may
not be used by companies", "companies may not use this
software", "enterprise/corporate use of this software is
prohibited", "use in a business / a business setting is
prohibited", "commercial deployment of this software is
prohibited"; "companies may use this software", "designed
for enterprise use" and "enterprise use is permitted / not
prohibited" stay CLEAR), the commercial-activity and
profit-making object ("use in connection with any commercial
activity is prohibited", "use for any commercial activity is
prohibited", "profit-making use is prohibited"), the compound
class frame ("corporate/enterprise/commercial customers may
not use this software", "use by enterprise customers is
prohibited"; a class subject such as "businesses/companies
are not allowed to use this software" flags REVIEW
noncommercial, never excluded-party, because a class is not
a named party), and the within/inside-organization frame
("use within a company/an enterprise is prohibited", "use
inside a business is prohibited"), embed/include in a commercial
product or a product you sell, selling access to the
software, charging fees for services based on/using the
software,
sell/charge-a-fee bans (charging for support or
warranty stays CLEAR), for-profit/revenue use, companies-must-pay
and at-work gates, and a license or bare subscription being
required for production or commercial use in either word order;
source-available frames cover the bare subscription gate, the
payment-noun gate in either order ("use in production requires
payment", "production use requires a fee", "hosted use requires
a paid plan/paid subscription", "payment is required for hosted
use"), offer/hosting to third parties as a service, the SaaS
object in either order ("you may not offer/use this software as
a SaaS product/offering/service", "offering this software as a
SaaS product is prohibited", "use as part of a SaaS offering is
prohibited", "software-as-a-service use is prohibited") and the
network-availability object ("you may not make this software or
its functionality available to third parties over a network",
"making it available over a network / as a hosted or managed
service is prohibited", "you may not provide access over the
internet", "providing it as a service over a network is
prohibited", "offer the functionality to third parties"), which
require a prohibition frame, so a benign SaaS mention ("you may
offer it as SaaS", deployment documentation) stays CLEAR;
the hosted/third-party/production frame in either word order
("you may not operate/run/use this software as a hosted/
managed/cloud/platform service", "operating this software as
a hosted service is prohibited", "you may not provide/offer
hosted services using this software", "you may not provide
services to third parties", "make this software available to
others as a cloud service" under a ban, "deploy/operate/host
for third parties", "you may not allow/permit others or
third parties to access this software", "third-party access
is prohibited", "production/hosted use of this software is
prohibited", "use/running this software in production is
prohibited", "you may not use this software in a production
environment"), the beneficiary frame ("you may not
deploy/host/operate/run this software for customers/others/
clients/the public", "hosting this software for others is
prohibited", "deployment for third parties/customers is
prohibited", "run this software for the benefit of third
parties" under a ban), the hosting/deployment noun subject
("commercial hosting / hosted deployment / hosting /
production deployment of this software is prohibited"), the
hosted-basis and public-offering frame ("you may not offer
this software on a hosted basis", "offering this software
to the public over the internet is prohibited"), and the
make-available/provide-access beneficiary frame ("you may
not make this software available to customers/others",
"you may not provide access to this software to
customers"), the beneficiary-services frame ("you may not
use this software to provide/offer services to customers/
others/clients", "providing services to others using this
software is prohibited"), the service-bureau object
("service bureau use is prohibited", "you may not operate
this software as a service bureau"), the cloud object
("use to offer a cloud service is prohibited", "you may not
make this software available through/via a cloud platform",
"you may not host/deploy this software in the cloud",
"hosting in the cloud for external users is prohibited"),
the remote-access object ("remote access by third parties/
customers is prohibited", "you may not provide/allow remote
access"), the external-user frame ("hosting/deploying for
external users is prohibited", "external users may not
access a hosted instance", "access by external users is
prohibited"), the hosted-product object ("you may not
distribute this software as a hosted product/service"), and
the Elastic/SSPL service object ("you may not make this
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
interact over a network", "you may not use/deploy this
software in a multi-tenant environment/configuration",
"multi-tenant use is prohibited");
permissions such as "you may operate this
software as a hosted service", "you may deploy this
software for customers", "you may provide services to
customers", "service bureau use is permitted / not
prohibited", "you may host this software in the cloud",
"remote access is permitted", "external users may access a
hosted instance", "production use is permitted",
"third-party access is permitted", "you may make this
software available as a service", "hosted access is
permitted", "users may interact over the internet" and
"designed for multi-tenant use" stay CLEAR);
revenue-
threshold and user-cap paid gates, read-but-not-run terms, and
deploy/deployment-to-production bans; competing frames cover the
rival object in either order ("developing a rival product is
prohibited"), the competitor subject, and substitute/
competitive bans ("use to build a substitute product / create
a substitute service is prohibited", "offering a directly
competitive offering is prohibited"); crawl frames cover automated querying, automated-extraction
bans ("automated extraction of content from this repository
is prohibited"; a benign extraction feature stays CLEAR) and index/mirror
verb bans; standalone data-mining bans ("data mining of this
repository is prohibited", "you may not data mine this
repository") flag under `ai-training-ban` next to text-and-data-
mining; a text-and-data-mining or AI-training rights reservation
("all rights ... are expressly reserved", "TDM opt-out") flags
as an AI restriction, as do plain "training on this code is not
allowed" and "no part of this software may be used as training
data". Generic subjects are not parties: GPL's "You may not
propagate or modify a covered work ..." stays CLEAR.

Verbatim standard licenses stay CLEAR: the full MIT, Apache-2.0
(including the patent-termination clause), BSD-2-Clause, GPL-2.0,
GPL-3.0, LGPL-2.1, LGPL-3.0, MPL-2.0, and CC0-1.0 texts are pinned
in `test/fixtures/licenses/` and scanned by the test suite.
Standard clauses ("AS IS", without warranty, patent termination,
trademark and patent-portfolio carve-outs) and benign double
negations ("nothing in this license prohibits/forbids ...",
"does not forbid ...", "there is no prohibition/ban/restriction
on crawling/training/commercial use/SaaS/data mining", "<activity>
is not prohibited/forbidden/banned" ("training models on this
software is not prohibited", "crawling this repository is not
prohibited", "commercial use is not prohibited"; a real ban or a
named-party exception after but/except still flags), "nothing herein shall be
construed to prohibit ...", "nothing stops you from offering a
competing service", "not confined/restricted/limited to academic
use") and explicit
permissions to compete
("you may build products that compete with us") are stripped at
clause level before patterns run,
so a bespoke restriction on the same line or in the same
paragraph is still reported. Text is segmented by sentence:
wrapped lines join until the sentence or paragraph ends, however
many lines that takes, colon lists stay together, and a finding
reports the line its sentence starts on. The same rule restated
in one paragraph (for excluded-party, about the same party) is
reported once.

clausegate is pattern-based and reads local files only. It is not
legal advice and does not replace a license database scanner.
