"""Every tunable in Bulwark.

There are no magic numbers anywhere else in this codebase. If a value can be
argued about, it is a named field here with a comment naming its source or the
reasoning behind it, so that the argument happens in one place and is visible to
whoever reads the ranking and disagrees with it.

Settings are read from the environment with the ``BULWARK_`` prefix, falling
back to ``.env``, falling back to the defaults below.
"""

from __future__ import annotations

from datetime import date
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration for the whole system, sourced from env then ``.env``."""

    model_config = SettingsConfigDict(
        env_prefix="BULWARK_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    # ----------------------------------------------------------------------
    # Feed endpoints
    # ----------------------------------------------------------------------

    #: NVD 2.0 CVE API. Documented at https://nvd.nist.gov/developers/vulnerabilities
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    #: CISA's Known Exploited Vulnerabilities catalogue, published as one JSON
    #: document. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
    kev_catalog_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )

    #: FIRST EPSS daily scores, gzipped CSV of every scored CVE.
    #: https://www.first.org/epss/data_stats
    epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

    #: Optional NVD API key. Absent is fine — it only changes how long we wait
    #: between requests. Request one free at
    #: https://nvd.nist.gov/developers/request-an-api-key
    nvd_api_key: str | None = None

    #: GitHub Security Advisories, the global database rather than any one
    #: repository's. https://docs.github.com/rest/security-advisories/global-advisories
    ghsa_api_url: str = "https://api.github.com/advisories"

    #: Vendor advisory feeds, one URL per vendor. Three vendors, three dialects
    #: of RSS between them, and three completely different ideas of what belongs
    #: in a description field. That inconsistency is the point: it is what the
    #: corpus actually looks like, and flattening it into a house style here
    #: would hide the retrieval problem rather than solve it.
    vendor_feed_urls: dict[str, str] = Field(
        default_factory=lambda: {
            # Cisco PSIRT. RSS 2.0, with the advisory body in the description
            # and a great deal of incidental whitespace.
            "cisco": (
                "https://sec.cloudapps.cisco.com/security/center/psirtrss20/"
                "CiscoSecurityAdvisory.xml"
            ),
            # Red Hat security errata. RSS 2.0. Titles carry the RHSA
            # identifier and a severity word; the CVE identifiers live in the
            # body rather than in any structured field, which is precisely why
            # the chunker has to extract them from the prose.
            "redhat": "https://access.redhat.com/security/data/metrics/rhsa.rss",
            # Microsoft Security Update Guide. RSS 2.0 with HTML-escaped
            # descriptions and a non-standard Revision attribute on each item.
            "microsoft": "https://api.msrc.microsoft.com/update-guide/rss",
        }
    )

    #: Optional GitHub personal access token. The global advisories endpoint is
    #: public, so this is not required — it raises the rate limit from 60
    #: requests per hour to 5000. No scopes are needed; a token with no
    #: permissions at all works, which is the one to issue.
    github_token: str | None = None

    #: GitHub caps ``per_page`` at 100 across the REST API.
    ghsa_results_per_page: int = 100

    #: Derived from the published rate limits above, halved for margin. 60/hour
    #: unauthenticated is one request per minute, which is unusable for a bulk
    #: seed; this is the single strongest argument for setting the token.
    ghsa_request_delay_seconds: float = 60.0
    ghsa_request_delay_seconds_with_token: float = 1.0

    #: Vendor feeds are small static XML documents served from a CDN, and the
    #: publishers set a ``ttl`` of 15 minutes on them. One request per feed per
    #: refresh is well inside anything they would object to.
    vendor_feed_request_delay_seconds: float = 2.0

    #: GHSA is amended more often than NVD but still not hourly.
    ghsa_cache_ttl_hours: float = 12.0

    #: Red Hat's feed covers only the last three days, so a cache older than
    #: that silently loses advisories rather than merely serving stale ones.
    vendor_feed_cache_ttl_hours: float = 6.0

    # ----------------------------------------------------------------------
    # Politeness towards free public services
    #
    # These feeds are run at public expense and have no commercial obligation
    # to us. Hammering them is both rude and a bad signal. The cache is a
    # courtesy requirement, not an optimisation.
    # ----------------------------------------------------------------------

    #: NVD's published guidance: 5 requests per rolling 30 seconds without an
    #: API key, 50 with one. Both figures are halved into a per-request delay
    #: with margin, because the window is rolling rather than fixed.
    nvd_request_delay_seconds: float = 6.0
    nvd_request_delay_seconds_with_key: float = 0.6

    #: NVD caps ``resultsPerPage`` at 2000 for the CVE API.
    nvd_results_per_page: int = 2000

    #: NVD rejects a server-side date range wider than 120 days.
    nvd_max_date_window_days: int = 120

    #: Total attempts per request, including the first. Applies to HTTP 429 and
    #: 5xx only; 4xx other than 429 is a bug in our request and fails at once.
    http_max_attempts: int = 4

    #: Exponential backoff: delay = base * (2 ** (attempt - 1)), capped. A
    #: server-supplied ``Retry-After`` header always wins over this.
    http_backoff_base_seconds: float = 2.0
    http_backoff_max_seconds: float = 60.0

    #: Per-request timeout. Generous: NVD is genuinely slow under load, and a
    #: premature timeout turns into a retry, which is the opposite of polite.
    http_timeout_seconds: float = 60.0

    # ----------------------------------------------------------------------
    # Cache
    # ----------------------------------------------------------------------

    #: Root of the on-disk intelligence cache. The layout beneath it is stable
    #: so that a snapshot can be committed as eval golden data later.
    cache_dir: Path = Path("var/cache")

    #: CVE records are amended occasionally but rarely within a day.
    nvd_cache_ttl_hours: float = 24.0

    #: CISA adds to KEV on business days, sometimes more than once. Six hours
    #: keeps a working day reasonably fresh without polling the file hourly.
    kev_cache_ttl_hours: float = 6.0

    #: EPSS republishes once daily, around 07:00 UTC.
    epss_cache_ttl_hours: float = 24.0

    #: How stale an EPSS snapshot may be before a run declines to use it.
    #: Publication lags by a day or so normally, and longer over a holiday; a
    #: week is loose enough not to fire spuriously and tight enough that a feed
    #: which has genuinely stopped updating is noticed rather than trusted.
    epss_max_staleness_days: int = 7

    #: How far back ``fetch(since=...)`` reaches when the caller does not say.
    default_lookback_days: int = 365

    #: Oldest CVE publication date a triage run considers. Deliberately not
    #: "the last year": an unpatched host does not stop being vulnerable to a
    #: 2014 flaw because the flaw is old, and Heartbleed is still reachable on
    #: the public internet. 2010 is early enough to cover anything plausibly
    #: still running and late enough to keep the correlation set sane.
    triage_cve_floor_date: date = date(2010, 1, 1)

    # ----------------------------------------------------------------------
    # Exposure — how reachable an asset actually is
    #
    # These are the multipliers that stop a naive CVSS-maximum ranking. They
    # express network reachability by an unauthenticated remote attacker, not
    # severity of the flaw.
    # ----------------------------------------------------------------------

    exposure_multipliers: dict[str, float] = Field(
        default_factory=lambda: {
            # Directly addressable from the public internet. The reference
            # point; everything else is expressed relative to it.
            "internet": 1.0,
            # Reachable across a controlled boundary. An attacker must first
            # traverse a policy-enforcing device, which filters opportunistic
            # mass exploitation but not a targeted attempt.
            "dmz": 0.6,
            # Requires an existing foothold — phishing, a supply-chain
            # compromise, or lateral movement from a compromised edge host.
            # Well short of unreachable: most breaches end up here.
            "internal": 0.15,
            # Requires physical access or removable media. Deliberately not
            # zero: Stuxnet crossed an air gap, and a multiplier of zero would
            # let the ranking claim certainty it has not earned.
            "airgapped": 0.01,
        }
    )

    # ----------------------------------------------------------------------
    # Code reachability — whether the vulnerable code runs at all
    #
    # Independent of the exposure multipliers above and multiplied against
    # them, never merged with them. They answer different questions: exposure
    # asks whether an attacker can reach the host, this asks whether the flawed
    # code is there to be reached. Two quantities sharing one name in a ranking
    # is the defect class this project has already paid for twice, which is why
    # both are spelled out in full everywhere they appear. See
    # ``docs/adr/0006-code-reachability-as-a-second-factor.md``.
    # ----------------------------------------------------------------------

    code_reachability_multipliers: dict[str, float] = Field(
        default_factory=lambda: {
            # The advisory's own symbol is referenced in the tree. The
            # reference point: this is as close to "the vulnerable code runs"
            # as static analysis of imports can get, and it is not discounted.
            "symbol_referenced": 1.0,
            # The package is imported, but the symbol the advisory blames is
            # not named. Barely discounted, because an import-level analysis
            # cannot see dynamic dispatch and the symbol may well be reached
            # by a route this parser does not follow.
            "imported": 0.9,
            # In the manifest, imported nowhere in the tree that was read.
            # Substantially discounted, but deliberately nowhere near zero:
            # this means no import was found, not that the code cannot run,
            # and entry points, plugins and framework hooks are all invisible
            # here. Set on the same reasoning as the air-gapped exposure
            # multiplier, which is 0.01 rather than 0 for the same reason.
            "declared": 0.25,
            # Not a dependency of any repository deployed to this host. The
            # lowest, and still not zero: the inventory's repository coverage
            # is itself partial, and a package can be installed on a host
            # without any repository declaring it.
            "absent": 0.1,
            # Not knowing is not evidence of safety. An unreadable tree, an
            # ecosystem with no parser, or an advisory that names no symbol
            # must never make an item cheaper than one that was assessed —
            # otherwise the cheapest way to clear the board is to break the
            # parser. 1.0 is the only defensible value here.
            "undetermined": 1.0,
        }
    )

    #: The most a package the manifest places in development groups alone can
    #: price at, whatever its import verdict. Test, lint and build tooling does
    #: not ship in the artefact deployed to a host, so for that host the code is
    #: as absent as a package no repository declares — the same 0.1 as
    #: ``absent``, and not zero for the same reason. A ceiling rather than a
    #: verdict of its own, because a real repository's tests import their own
    #: tooling: without it a vulnerable test dependency reads ``imported`` at 0.9
    #: and is priced as production work, which is treating a lockfile as a
    #: deployment.
    #:
    #: Applied only where the line placing the package in a development group
    #: was located and no import of it was found outside test code. An import
    #: from code that ships contradicts the grouping, and the reading that keeps
    #: the work wins. It also rests on the deployment installing the runtime
    #: group alone, which is why every reason that uses it says so. See
    #: ``docs/adr/0006-code-reachability-as-a-second-factor.md``.
    development_scope_code_reachability_ceiling: float = 0.1

    #: Directory names whose contents run under a test runner rather than in
    #: the deployed artefact, by the convention test runners collect by. An
    #: import found only under these does not contradict a development-only
    #: grouping. Deliberately short, because the error is asymmetric: code
    #: wrongly counted as test code lets a development grouping discount code
    #: that ships, while test code wrongly counted as shipped only keeps work
    #: on the list.
    test_code_directories: tuple[str, ...] = ("tests", "test")

    #: Filename patterns that mark test code, by ecosystem, from the collection
    #: rules of the ecosystem's own test runner — for PyPI, pytest's defaults
    #: and its ``conftest.py``. An ecosystem missing here falls back to the
    #: directory convention alone, on the same asymmetry.
    test_code_filename_patterns: dict[str, tuple[str, ...]] = Field(
        default_factory=lambda: dict[str, tuple[str, ...]](
            pypi=("test_*.py", "*_test.py", "conftest.py"),
        )
    )

    #: Directory names that are never this repository's own source. Vendored
    #: trees and build output belong to somebody else; counting an import
    #: inside ``.venv`` would mark every transitive dependency IMPORTED and
    #: make the verdict describe the dependency graph rather than the code.
    reachability_excluded_directories: tuple[str, ...] = (
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "build",
        "dist",
        "site-packages",
        "vendor",
        "third_party",
    )

    #: CPE vendor and product for a package, where somebody has checked. There
    #: is no rule connecting the two: NVD publishes PyYAML as
    #: ``pyyaml:pyyaml``, requests as ``python:requests`` and the ``py``
    #: library as ``pytest:py``. A package missing from this map correlates
    #: against nothing and is reported as an unmapped component rather than as
    #: a package with no vulnerabilities — the identification-coverage rule
    #: from ``70d3b92`` applies here exactly as it does to installed products.
    #:
    #: Deliberately not defaulted to ``package:package``. That guess is right
    #: often enough to look like it works and wrong in the cases that matter:
    #: the PyPI client ``redis`` would correlate against the redis *server's*
    #: CVEs, including a 10.0, and manufacture a critical finding out of a
    #: naming coincidence.
    cpe_names_by_package: dict[str, tuple[str, str]] = Field(
        default_factory=lambda: {
            "pyyaml": ("pyyaml", "pyyaml"),
            "certifi": ("certifi", "certifi"),
            "requests": ("python", "requests"),
            "py": ("pytest", "py"),
            "urllib3": ("urllib3", "urllib3"),
            "jinja2": ("palletsprojects", "jinja"),
            "flask": ("palletsprojects", "flask"),
            "django": ("djangoproject", "django"),
            "paramiko": ("paramiko", "paramiko"),
            "asyncssh": ("asyncssh_project", "asyncssh"),
            "cryptography": ("cryptography_project", "cryptography"),
            "pillow": ("python", "pillow"),
            "lxml": ("lxml", "lxml"),
            "numpy": ("numpy", "numpy"),
            "setuptools": ("python", "setuptools"),
        }
    )

    #: Packages whose import name differs from their distribution name. The
    #: mapping is not derivable — ``PyYAML`` is imported as ``yaml`` and
    #: nothing in the name says so — and guessing wrong yields "no import
    #: found", which silently deprioritizes a real exposure. Keys are PEP 503
    #: normalised names; values are every module the distribution provides.
    #: Extended by observation rather than generated, so an entry missing here
    #: is a known gap rather than a silent wrong answer.
    import_names_by_package: dict[str, tuple[str, ...]] = Field(
        default_factory=lambda: {
            "pyyaml": ("yaml",),
            "pillow": ("PIL",),
            "beautifulsoup4": ("bs4",),
            "python-dateutil": ("dateutil",),
            "attrs": ("attr", "attrs"),
            "msgpack-python": ("msgpack",),
            "protobuf": ("google",),
            "scikit-learn": ("sklearn",),
            "opencv-python": ("cv2",),
            "python-jose": ("jose",),
            "pycryptodome": ("Crypto",),
            "setuptools": ("setuptools", "pkg_resources"),
            "typing-extensions": ("typing_extensions",),
        }
    )

    # ----------------------------------------------------------------------
    # Business context — what it costs when this particular host is wrong
    # ----------------------------------------------------------------------

    business_tier_weights: dict[str, float] = Field(
        default_factory=lambda: {
            # Revenue-bearing or safety-bearing. Outage is measured in
            # customer-visible minutes.
            "critical": 1.5,
            # Supports critical systems or a whole internal function. Outage is
            # measured in blocked colleagues.
            "important": 1.15,
            # The baseline every other weight is expressed against.
            "standard": 1.0,
        }
    )

    #: Applied once when an asset sits in any regulated scope (PCI, HIPAA, and
    #: so on). A regulated host carries obligations a purely technical score
    #: cannot see: audit-evidenced remediation deadlines, and a breach cost
    #: that includes disclosure. One flat uplift rather than one per scope,
    #: because the deadline pressure does not double when two regimes overlap.
    compliance_scope_multiplier: float = 1.3

    # ----------------------------------------------------------------------
    # Exploitation probability
    # ----------------------------------------------------------------------

    #: CISA lists a CVE in KEV only after exploitation has been *observed*.
    #: EPSS is a 30-day forecast and systematically under-states vulnerabilities
    #: that are already weaponised, so KEV membership floors the probability
    #: upward rather than replacing it. 0.9 rather than 1.0 leaves room for the
    #: observed case to be irrelevant to this environment.
    kev_exploitation_probability_floor: float = 0.9

    #: CVSS v3.1 base scores run 0.0 to 10.0. Normalising to 0-1 keeps every
    #: factor in the composite on the same scale.
    cvss_max_base_score: float = 10.0

    #: The composite is a product of factors in [0, 1] and weights above 1;
    #: scaling to a nominal 0-100 makes the printed output legible. It is an
    #: ordering heuristic, not a percentage of anything.
    risk_score_scale: float = 100.0

    # ----------------------------------------------------------------------
    # Effort — engineer-hours, the currency a security team actually spends
    #
    # Baselines from published remediation-time studies and from what these
    # changes cost in practice. They are estimates and are labelled as such;
    # their job is to make two items comparable, not to bill anyone.
    # ----------------------------------------------------------------------

    remediation_base_hours: dict[str, float] = Field(
        default_factory=lambda: {
            # Vendor patch exists: test, schedule, apply, verify.
            "patch_available": 2.0,
            # Setting change or feature disable. Cheapest real fix.
            "config_change": 1.0,
            # Major or minor version bump: dependency review, regression
            # testing, and a rollback plan.
            "version_upgrade": 8.0,
            # Nothing to install. Someone must design, document and review a
            # compensating control, then own it until a fix ships.
            "no_fix_available": 16.0,
        }
    )

    #: Each additional affected host after the first. Sub-linear because the
    #: testing and approval work is done once and the rollout is repeated.
    remediation_hours_per_additional_host: float = 0.5

    #: Coordination overhead added by how rarely the owning team can touch the
    #: box. Additive, not multiplicative: waiting for a change window costs
    #: meetings and out-of-hours attendance, not more engineering.
    maintenance_window_coordination_hours: dict[str, float] = Field(
        default_factory=lambda: {
            "daily": 0.0,
            "weekly": 1.0,
            "monthly": 3.0,
            # No recurring window expressed in the inventory: someone has to
            # negotiate one.
            "unscheduled": 4.0,
        }
    )

    # ----------------------------------------------------------------------
    # The financial model — expected annual loss, in dollars
    #
    # Every constant below is an assumption, and each one is here rather than
    # inside a function so that a reader who disagrees with a number can find
    # it, change it, and see exactly what moves. ``docs/business-model.md``
    # cites the source for each and states the model's limits: it is an
    # ordering heuristic, not an actuarial estimate.
    #
    # Two inputs are deliberately *not* duplicated here. P(exploit) is
    # ``exploitation_probability()`` — EPSS floored by KEV — and P(reachable)
    # is ``exposure_multipliers`` above. Re-declaring either would create a
    # second source of truth that could drift from the ranking it is supposed
    # to explain.
    # ----------------------------------------------------------------------

    #: Hours of outage to expect *if* a vulnerability is exploited, by CVSS
    #: severity band. This is incident duration, not remediation effort — the
    #: hours a service is degraded while the compromise is contained, which is
    #: what multiplies against revenue dependency. The shape is that a more
    #: severe compromise takes longer to notice, scope and contain; the
    #: magnitudes are order-of-magnitude estimates from published
    #: incident-response duration reporting and are labelled as such.
    downtime_hours_by_severity: dict[str, float] = Field(
        default_factory=lambda: {
            # Full compromise of the service. Containment, rebuild, restore.
            "critical": 8.0,
            # Significant compromise; contained without a full rebuild.
            "high": 4.0,
            # Degradation or partial disclosure.
            "medium": 2.0,
            # Nuisance-level impact.
            "low": 0.5,
        }
    )

    #: CVSS v3.1 severity band lower bounds, as published by FIRST. Kept as
    #: data rather than as ``if`` statements so the bands and the hours above
    #: are read from the same place.
    cvss_severity_bands: dict[str, float] = Field(
        default_factory=lambda: {
            "critical": 9.0,
            "high": 7.0,
            "medium": 4.0,
            "low": 0.0,
        }
    )

    #: Cost of one disclosed record, by the regime that governs it. Figures of
    #: this order are published annually in IBM's *Cost of a Data Breach*
    #: report, whose industry breakdown consistently puts healthcare highest.
    #: They are averages across a whole industry and should be replaced with
    #: an organisation's own figure before anyone acts on the dollar amounts.
    #:
    #: ``sox`` is absent on purpose rather than by oversight. Sarbanes-Oxley
    #: governs the integrity of financial reporting, not the disclosure of
    #: personal data; charging it a per-record breach cost would be a category
    #: error. A SOX-scoped host still carries
    #: ``compliance_scope_multiplier`` in the risk ranking, which is where its
    #: audit and deadline pressure belongs.
    breach_cost_per_record_usd: dict[str, float] = Field(
        default_factory=lambda: {
            # Payment card data. Card-brand fines and reissuance dominate.
            "pci": 180.0,
            # Protected health information. The most expensive record class in
            # every year of the report cited above.
            "hipaa": 410.0,
        }
    )

    #: How many records compromising **one host** is assumed to expose, by
    #: business tier.
    #:
    #: **This is the weakest input in the model and it is stated as such.** The
    #: committed inventory records no data volumes, so this is an assumption
    #: standing in for a measurement rather than a figure derived from
    #: anything. It is a named constant precisely so that a reader can see the
    #: gap instead of finding a hard-coded number inside the arithmetic.
    #:
    #: The quantity is deliberately *records reachable through a single
    #: compromised host*, not records the organisation holds. Those differ by
    #: orders of magnitude, and the second is the wrong one: it would charge
    #: every host in a PCI estate for the entire customer database, which both
    #: multiply-counts the same records across hosts and prices a compromise
    #: as though every incident were a total breach. The sensitivity note in
    #: ``docs/business-model.md`` records what happens under the other reading
    #: — it swamps the downtime term by roughly ten to one and the ranking
    #: collapses into "is this host in a regulated scope".
    records_at_risk_by_business_tier: dict[str, float] = Field(
        default_factory=lambda: {
            "critical": 5_000.0,
            "important": 1_000.0,
            "standard": 100.0,
        }
    )

    #: What fraction of the expected annual loss a remediation actually
    #: removes. Not 1.0, because remediation is not uniformly complete: a
    #: vendor patch closes the flaw, a configuration change usually reduces
    #: exposure without eliminating the underlying defect, and a compensating
    #: control for something with no fix available is the weakest of the four.
    #:
    #: This is the ``Δ`` in risk reduction per engineer-hour. Setting every
    #: value to 1.0 recovers the naive model in which any fix is a complete
    #: one, and the ordering it produces is compared against this one in the
    #: sensitivity note.
    remediation_loss_reduction: dict[str, float] = Field(
        default_factory=lambda: {
            "patch_available": 0.95,
            "config_change": 0.80,
            "version_upgrade": 0.95,
            "no_fix_available": 0.50,
        }
    )

    #: The forecast window EPSS publishes over, in days.
    #:
    #: EPSS is a **30-day** probability, and the loss model is annual. Those
    #: cannot be multiplied together without a conversion, and omitting it
    #: would put a thirty-day expectation under a heading that says "annual" —
    #: a mislabelling rather than a rounding error, and precisely the kind of
    #: unearned figure that would discredit every other number in the brief.
    #:
    #: The conversion treats each window as an independent trial:
    #: ``1 - (1 - p) ** (365 / window)``. It is monotone in ``p``, so every
    #: invariant the ranking depends on survives it, and it saturates for
    #: already-weaponised vulnerabilities — which is the honest outcome. The
    #: difference between 0.90 and 0.94 over thirty days is noise over a year;
    #: what should separate two such items is blast radius and cost to fix,
    #: and after this conversion that is exactly what does.
    epss_forecast_window_days: float = 30.0

    #: Base score at or above which an item is severe enough that leaving it
    #: off the week's work needs an explicit reason. CVSS 7.0 is the published
    #: lower bound of "high" and is the number a reader would use themselves.
    #:
    #: This drives the brief's "what we are not doing" section, which exists
    #: because a ranking that silently omits a 9.8 looks like a ranking that
    #: missed it. Naming the item and the factor that demoted it is the whole
    #: argument of this system, so it is stated rather than left implicit.
    deprioritized_cvss_floor: float = 7.0

    #: How many deprioritized items the brief names. Enough to show the
    #: pattern, few enough to stay readable; the count of the rest is always
    #: reported, so nothing is hidden by this limit.
    deprioritized_items_shown: int = 5

    #: Effort floor, in engineer-hours, used only as the divisor in risk
    #: reduction per engineer-hour. No remediation in this model costs zero
    #: hours, but the divisor is guarded anyway: a zero would make the ratio
    #: infinite and put an item at the top of the ranking by arithmetic
    #: accident rather than by merit. Divide-by-zero is the one failure a
    #: ranking must never resolve in favour of the ranked item.
    minimum_effort_hours: float = 0.25

    # ----------------------------------------------------------------------
    # Inventory generation
    # ----------------------------------------------------------------------

    #: Seed for the synthetic inventory generator. Any fixed integer works; the
    #: point is that it never changes, so regeneration is byte-identical.
    inventory_seed: int = 8675309

    #: Every date in the generated inventory is derived from this, never from
    #: the wall clock. A generator that reads today's date is not reproducible.
    inventory_as_of_date: date = date(2026, 8, 1)

    #: Host count for the generated fleet.
    inventory_host_count: int = 40

    # ----------------------------------------------------------------------
    # Triage behaviour
    # ----------------------------------------------------------------------

    #: Assets past their decommission date are a data-quality problem, not a
    #: workload. They are held out of the ranking and reported separately, so
    #: nobody spends a maintenance window patching a host that should be gone.
    #: Flip this to include them anyway.
    include_decommissioned_assets: bool = False

    #: Rows printed by the CLI unless overridden.
    triage_default_row_limit: int = 25

    # ----------------------------------------------------------------------
    # Advisory corpus store
    # ----------------------------------------------------------------------

    #: Postgres with pgvector. The default matches ``docker-compose.yml``, which
    #: is local-dev infrastructure with throwaway credentials bound to the
    #: loopback interface. A real deployment overrides this from the
    #: environment; nothing in this repo ever writes a real one down.
    #:
    #: Port 5433 rather than 5432, so that Bulwark's container does not fight
    #: whatever Postgres the developer already runs. See the compose file.
    database_url: str = "postgresql://bulwark:bulwark@127.0.0.1:5433/bulwark"

    #: Statement timeout for store queries. Retrieval that has not answered in
    #: this long is a missing index or a runaway sequential parse, not a slow
    #: day, and it should surface as an error rather than as latency.
    database_statement_timeout_seconds: float = 30.0

    # ----------------------------------------------------------------------
    # Chunking
    #
    # Advisory-aware rather than fixed-window: the sizes below are the bounds
    # applied *within* a section that is already too long to embed whole, never
    # a window slid blindly across the whole document.
    # ----------------------------------------------------------------------

    #: Target characters per chunk. Roughly 300 tokens, comfortably inside the
    #: 512-token window of the embedding model and large enough to keep a
    #: mitigation paragraph intact with its surrounding sentence.
    chunk_target_characters: int = 1200

    #: Overlap between consecutive chunks split out of one oversized section,
    #: so a sentence spanning the boundary is retrievable from either side.
    chunk_overlap_characters: int = 150

    #: Below this a chunk is merged into its neighbour instead of stored. A
    #: 30-character fragment retrieves noisily and cites nothing useful.
    chunk_min_characters: int = 120

    # ----------------------------------------------------------------------
    # Embedding
    # ----------------------------------------------------------------------

    #: Runs locally through sentence-transformers. No API key, no per-query
    #: cost, and identical output on any machine — which is what makes an
    #: evaluation number comparable across machines at all.
    embedding_model_name: str = "BAAI/bge-small-en-v1.5"

    #: Output width of the model above. This is the width of the ``vector``
    #: column, so changing the model means rebuilding the store, not just
    #: editing this line. ``store.py`` checks the two agree and refuses to run
    #: if they do not.
    embedding_dimensions: int = 384

    #: Documents embedded per forward pass during seeding.
    embedding_batch_size: int = 64

    #: BGE models are trained with an asymmetric instruction: queries carry this
    #: prefix and documents carry none. Omitting it costs several points of
    #: recall, and it is the single most commonly missed detail with this
    #: family. https://huggingface.co/BAAI/bge-small-en-v1.5
    embedding_query_instruction: str = "Represent this sentence for searching relevant passages: "

    # ----------------------------------------------------------------------
    # Retrieval
    #
    # Hybrid: dense vector similarity for prose, lexical search for
    # identifiers. Identifier strings — CVE, CPE, product names — are exactly
    # where pure embedding search fails, because "CVE-2021-44228" and
    # "CVE-2021-44832" sit almost on top of each other in embedding space and
    # are completely different vulnerabilities.
    # ----------------------------------------------------------------------

    #: Candidates drawn from each arm of the hybrid search before fusion.
    retrieval_vector_candidates: int = 30
    retrieval_lexical_candidates: int = 30

    #: Reciprocal rank fusion constant. 60 is the value from Cormack et al.
    #: (2009), which introduced RRF and found it insensitive over a wide range;
    #: it is the field default for good reason and is not worth tuning first.
    retrieval_fusion_k: int = 60

    #: Candidates surviving fusion that are handed to the reranker.
    retrieval_rerank_candidates: int = 20

    #: Chunks finally handed to the agent. Small on purpose: every chunk is
    #: untrusted text from the internet, and a wide context is both more
    #: expensive and more attackable.
    retrieval_final_k: int = 6

    #: Whether a question that names a CVE or an advisory is answered from the
    #: advisory about it first. Applied after the reranker as a stable
    #: partition: chunks about a named identifier keep the reranker's order
    #: among themselves and go ahead of every chunk that is not. The
    #: cross-encoder still chooses between sections of the right advisory, the
    #: job it was kept for, and can no longer put a neighbouring advisory's
    #: sections in front of it — which it did for CVE-2021-44228, pushing that
    #: record's description, severity and affected versions out of the six
    #: chunks the researcher reads in favour of CVE-2021-45046's. A flag so the
    #: retrieval evaluation can measure both paths, as with ``rerank_enabled``.
    retrieval_subject_first: bool = True

    # ----------------------------------------------------------------------
    # Reranking
    # ----------------------------------------------------------------------

    #: Cross-encoder rather than a bi-encoder: it reads query and candidate
    #: together, which is what lets it catch the near-miss identifier the dense
    #: arm ranked highly. Runs locally, so its cost is latency rather than
    #: money.
    rerank_model_name: str = "cross-encoder/ms-marco-MiniLM-L6-v2"

    #: Whether the rerank stage runs. Measured in ``docs/evaluation.md``. Kept
    #: because it improves accuracy; per the priority contract it stays even
    #: though it is the slowest stage in the path, and this flag exists to
    #: reproduce that measurement, not to switch the stage off to save time.
    rerank_enabled: bool = True

    # ----------------------------------------------------------------------
    # Language model
    #
    # Reached over an OpenAI-compatible HTTP API, which is a wire protocol
    # rather than a vendor choice. Today it points at LM Studio on this
    # machine; pointing it at a hosted endpoint is a change to these three
    # fields and nothing else.
    # ----------------------------------------------------------------------

    llm_base_url: str = "http://localhost:1234/v1"

    #: Whatever the endpoint at ``llm_base_url`` calls the model it is serving.
    #: LM Studio namespaces its identifiers, so this is not the same string as
    #: the model's name on disk.
    #:
    #: **An instruct model, not a reasoning model, and that is the requirement
    #: rather than a preference.** M4 measured `qwen3.5-9b` answering a
    #: 109-token judgement prompt with `finish_reason: length`, 3,987 output
    #: tokens of which 3,986 were reasoning, and **zero characters of content**,
    #: in 516 s. It never reached its JSON. Four of the six nodes ask for
    #: judgement over a short prompt, which is the shape that makes a reasoning
    #: model deliberate longest; the researcher escapes it only because
    #: retrieved evidence grounds the answer.
    #:
    #: The same prompt on this model: `finish_reason: stop`, 24 output tokens,
    #: **0 reasoning tokens**, valid JSON, **2.1 s cold and 1.3 s warm**. That
    #: is not a tuning difference, it is the difference between a system that
    #: answers and one that does not.
    #:
    #: The `-vl` is the vision-language variant, and it is not a mistake: it is
    #: the 7B instruct model with an image encoder attached, nothing here sends
    #: an image, and the text path is what was measured above. A text-only
    #: build of the same model would do as well.
    llm_model: str = "qwen/qwen2.5-vl-7b"

    #: OpenAI-compatible clients require the header to be present even when the
    #: server ignores it, and LM Studio ignores it. This is a placeholder, not
    #: a credential; a real endpoint supplies a real key from the environment.
    llm_api_key: str = "not-a-secret-local-endpoint"

    #: Zero, because a triage claim that changes between two runs over identical
    #: evidence cannot be evaluated and should not be trusted.
    llm_temperature: float = 0.0

    #: Raised from 2048 at M3 after measurement, and the measurement is the
    #: point. Discarding a truncated reply is still correct — a truncated
    #: finding is an uncited one — but a ceiling the model routinely brushes
    #: against turns that safety behaviour into a silent failure mode: the
    #: answer becomes an abstention for a reason that has nothing to do with
    #: the evidence.
    #:
    #: Across 31 calls measured at M3 the completion ran to a median of 1,443
    #: tokens and a maximum of 1,955. Most of that was a reasoning model
    #: thinking — see ``llm_model`` — and on the instruct model M4 settled on,
    #: the same work fits in a small fraction of it. 4096 is kept anyway: it
    #: costs nothing when unused, and the ceiling exists for the reply that
    #: runs long rather than for the median one.
    #:
    #: **This number is only safe in relation to the endpoint's loaded context
    #: length**, which is a server-side setting this file cannot see. The
    #: largest prompt this system sends is 3,762 tokens (measured, see
    #: ``docs/measurements/context-curve.json``), so a 4,096-token context
    #: leaves roughly 330 tokens for the reply and truncates almost every
    #: research answer. Load the model with at least 8k; the M4 runs used
    #: 16,384.
    llm_max_tokens: int = 4096

    #: A failure bound, not a latency target. It exists to stop a call that has
    #: hung, and it must never fire on a call that was about to be correct —
    #: latency is fourth in the priority contract and waiting is cheaper than a
    #: wrong answer.
    #:
    #: It has moved twice, both times on measurement. M3 raised it 180 → 1200
    #: because the reasoning model then configured spent 150-200 s thinking per
    #: research call and judging calls exceeded 600 s. M4 brought it back to
    #: 180 because the instruct model answers a judgement prompt in **1.3-2.1
    #: s** and a research call over six chunks in a few seconds — 180 s is
    #: roughly sixty times the observed cost, which is the headroom this is
    #: supposed to have, and 1200 s meant a genuinely hung call blocked a run
    #: for twenty minutes before anyone found out.
    llm_timeout_seconds: float = 180.0

    #: How large a prompt the pre-flight check sends before a run is allowed to
    #: start, in approximate tokens.
    #:
    #: 5,000 because the largest prompt this system produces is a researcher
    #: call over six retrieved chunks, measured at ~4,300 tokens, and the check
    #: is worthless if it passes on a server that would refuse a real one. The
    #: floor the endpoint must clear is this plus `llm_max_tokens`, derived
    #: rather than configured so the two cannot drift apart.
    #:
    #: This is not a limit on anything. It is the size of one probe, sent once,
    #: to establish that an eighty-minute run is worth starting — see
    #: `bulwark.agents.backend.check_endpoint` and the two evaluation runs in
    #: `docs/evaluation.md` that were invalidated for want of it.
    llm_preflight_prompt_tokens: int = 5000

    #: Prompt files under ``agents/prompts/``, referenced by name so the
    #: version in use is recorded in configuration rather than buried in an
    #: import. One per node that talks to a model; the correlator has one even
    #: though it usually does not call a model at all, because when it does the
    #: prompt is the whole interface.
    researcher_prompt: str = "researcher.v2.md"
    supervisor_prompt: str = "supervisor.v1.md"
    correlator_prompt: str = "correlator.v1.md"
    analyst_prompt: str = "analyst.v3.md"
    planner_prompt: str = "planner.v1.md"
    critic_prompt: str = "critic.v1.md"

    #: The judge gets its own budget, separate from the researcher's, and the
    #: separation is what matters rather than the number. A researcher reply is
    #: a JSON array of findings with claims and confidences in it, and needs
    #: room. A judge reply is ``{"verdict": ..., "reason": "one sentence"}`` —
    #: perhaps 40 tokens.
    #:
    #: **Everything below this line is a record of a problem M4 removed by
    #: changing the model**, kept because it is the clearest case in this
    #: project of a number being tuned to work around the wrong thing. The
    #: instruct model emits no reasoning tokens at all, so none of the
    #: measurements below reproduce and the value is no longer load-bearing.
    #:
    #: Sharing ``llm_max_tokens`` with the researcher made judging unusable.
    #: This is a reasoning model that thinks to fill whatever budget it is
    #: given, so at 4096 a single judging call ran past ten minutes: nearly all
    #: of it spent deliberating, then two lines of JSON. Twenty calls became a
    #: multi-hour job for output that fits in a tweet.
    #:
    #: 4096, from measurement rather than from reasoning about it. Two probes
    #: against real judge prompts, ``max_tokens`` set high enough not to bind:
    #:
    #: | prompt | completion | of which reasoning | elapsed |
    #: |--------|-----------:|-------------------:|--------:|
    #: | 309 chars   | 1,859 | 1,810 | 491 s |
    #: | 2,338 chars | 3,001 | 2,962 | 778 s |
    #:
    #: So the answer itself is ~40 tokens and the deliberation is 1,800-3,000
    #: of them, largely independent of how much material it is given. A budget
    #: below ~3,200 truncates mid-thought and the reply never becomes JSON —
    #: which is exactly what an earlier attempt at 1536 did, producing a run of
    #: unparseable verdicts that looked like the judge disagreeing.
    #:
    #: Note what this does *not* buy: speed. At ~3.9 tokens/second the floor is
    #: eight minutes a call whatever the prompt, so trimming the material was
    #: wasted effort. Making calibration quick needs a different model, not a
    #: different number.
    judge_max_tokens: int = 4096

    # ----------------------------------------------------------------------
    # The multi-agent graph
    #
    # Numbers that bound how much work the graph does, and none of them bound
    # what it *identifies*. Correlation and scoring cover every asset and every
    # record on every run — see the priority contract. What these limit is how
    # far the expensive per-item model calls reach into an ordering that is
    # already complete before a model is involved.
    # ----------------------------------------------------------------------

    #: How many distinct CVEs the researcher and analyst are asked about,
    #: taken from the top of the deterministic ranking.
    #:
    #: Not a cap on the ranking. Every asset is correlated and every pair is
    #: scored and ordered whatever this is set to; raising it costs time and
    #: changes no position. Five because that is where the measurement lands:
    #: one research call over six retrieved chunks costs 150-200 s against the
    #: local reasoning model, and the analyst adds a second call per item, so
    #: this number times two is most of a run's wall clock.
    triage_researched_items: int = 5

    #: How many times the critic may send a plan back before the run escalates
    #: with the unresolved objections attached.
    #:
    #: Two, and the reason it is small is that a third pass is evidence the
    #: loop is not converging rather than evidence the plan is nearly right.
    #: A critic that has objected twice to the same thing is disagreeing with
    #: the planner about something neither can settle, and the useful response
    #: is to put it in front of a human with both arguments intact — which is
    #: what escalation does, and what M5's gate will receive.
    critic_max_revisions: int = 2

    #: How many ambiguous version strings the correlator may ask the model
    #: about in one run.
    #:
    #: This bounds *consultation*, not coverage, and the distinction is the
    #: whole reason it is allowed to exist. Every ambiguous pair is reported in
    #: the escalation queue whether or not the model was asked about it, so a
    #: pair beyond this limit is exactly as visible as it was at M1 — declined,
    #: named, and waiting for judgement. Nothing is dropped.
    #:
    #: 25 from measurement: a live run over the committed inventory produces
    #: 152 ambiguous comparisons across 18 hosts, and at 150-200 s a call,
    #: consulting on all of them would add seven hours to a run whose useful
    #: output was ready in one. The frozen eval snapshot produces zero, which
    #: is why the consultation path is exercised by a second inventory fixture
    #: built for it rather than by the main one.
    correlator_llm_consultation_limit: int = 25

    #: Where the correlator writes its per-run consultation log. One JSON file
    #: per run, named by run identifier. Under ``var/`` because it is a run
    #: artefact rather than a source file, and it is read by the eval harness.
    consultation_log_dir: Path = Path("var/consultations")

    # ----------------------------------------------------------------------
    # Planning — turning a ranking into a schedule somebody can execute
    # ----------------------------------------------------------------------

    #: How long one maintenance window is assumed to last.
    #:
    #: The inventory records *when* a window opens, as a cron expression, and
    #: not how long it stays open — which is honest, because no inventory
    #: format this project has seen records that either. Four hours is the
    #: conventional overnight change window and is stated as an assumption in
    #: the plan rather than presented as a fact about the estate.
    maintenance_window_duration_hours: float = 4.0

    #: How far ahead the planner will look for window occurrences, in days.
    #: Long enough to reach a monthly window twice over, so a team that can
    #: only be touched on the first Sunday still gets two candidate dates.
    planner_horizon_days: int = 70

    #: Work that cannot be fitted inside the horizon is reported as unscheduled
    #: rather than crammed into the last window. A schedule that silently
    #: overfills a window is a schedule nobody can execute, and the whole point
    #: of this node is producing one somebody can.
    #:
    #: Hosts with no recurring window at all ("unscheduled" in the inventory)
    #: are never invented one: they surface as work needing a window
    #: negotiated, which is a real and expensive state.
    planner_max_windows_per_team: int = 3

    # ----------------------------------------------------------------------
    # The human approval gate
    #
    # Nothing here decides *whether* a person is asked. That is a property of
    # the graph — see `agents/graph.py` — and it deliberately has no field,
    # because a setting that can switch the gate off is a gate that is off in
    # somebody's environment.
    # ----------------------------------------------------------------------

    #: Where an approved run writes its ticket draft. One file per approved
    #: run, under a gitignored directory: the drafts are output somebody pastes
    #: into a tracker by hand, not source, and they name real hostnames.
    ticket_draft_dir: Path = Path("out")

    #: The Langfuse score carrying the human's resolution: approved, edited or
    #: rejected. Named rather than hard-coded because it is the key somebody
    #: filters a dashboard on, and a name that only exists inside a function is
    #: a name nobody can look up.
    approval_score_name: str = "human-decision"

    #: The Langfuse score carrying how many changes the human made to the plan.
    #: Zero on an approval, which is the interesting value: a run of zeroes is
    #: the agent and the reviewer agreeing, measured rather than assumed.
    approval_edit_score_name: str = "human-edits"

    #: How long the interface waits for a reviewer before giving up on one
    #: question, in seconds. Thirty minutes, because a person reading a plan
    #: properly is a person who goes and asks somebody about a maintenance
    #: window first. A timeout drafts nothing — it is the interface declining
    #: to hold a question open forever, not a decision.
    approval_prompt_timeout_seconds: int = 1800

    #: Maintenance windows a reviewer can move work into at the gate, as cron
    #: expressions. Offered as named choices rather than a text box: a reviewer
    #: mistyping a cron field would move a change to a night nobody is on call,
    #: and the estate's own cadences are what they actually want anyway.
    #: A window that is not here can still be set by editing the inventory,
    #: which is where maintenance windows belong.
    approval_window_presets: dict[str, str] = Field(
        default_factory=lambda: {
            "Nightly, 02:00 UTC": "0 2 * * *",
            "Saturdays, 01:00 UTC": "0 1 * * 6",
            "Sundays, 02:00 UTC": "0 2 * * 0",
            "First week of the month, Sunday 02:00 UTC": "0 2 1-7 * 0",
        }
    )

    # ----------------------------------------------------------------------
    # Model pricing
    #
    # Per million tokens, keyed by model identifier. These are what turn a token
    # count into the dollar figure the run budget is enforced against.
    #
    # The configured local model is genuinely free — it runs on this machine and
    # bills nobody — so its entry is 0.0 rather than absent. That distinction
    # matters: absent means "nobody has said", and a cost mechanism that quietly
    # treats unknown as free is how a hosted endpoint gets swapped in and runs
    # unmetered. An unpriced model raises rather than defaulting.
    # ----------------------------------------------------------------------

    model_price_usd_per_million_input_tokens: dict[str, float] = Field(
        default_factory=lambda: {
            # LM Studio, local weights, no per-token charge of any kind.
            "qwen/qwen2.5-vl-7b": 0.0,
            "qwen/qwen3.5-9b": 0.0,
            "google/gemma-4-12b": 0.0,
        }
    )

    model_price_usd_per_million_output_tokens: dict[str, float] = Field(
        default_factory=lambda: {
            "qwen/qwen2.5-vl-7b": 0.0,
            "qwen/qwen3.5-9b": 0.0,
            "google/gemma-4-12b": 0.0,
        }
    )

    # ----------------------------------------------------------------------
    # Observability
    #
    # Spans are always constructed in process. Langfuse is where they are
    # *exported*, and export is the only part that can be switched off — an
    # unreachable collector must never change what the system does or how it is
    # measured, because the evaluation harness has to run on a machine with no
    # containers up at all.
    # ----------------------------------------------------------------------

    #: Langfuse server. The default matches ``docker-compose.yml``, which
    #: publishes on 3001 rather than 3000 for the same reason the corpus
    #: database publishes on 5433 — 3000 is the busiest port on a developer's
    #: machine and claiming it makes the first ``compose up`` fail.
    langfuse_host: str = "http://localhost:3001"

    #: Project keys, issued by the Langfuse UI on first run and written to
    #: ``.env``. Absent means export is skipped and every span is still built,
    #: recorded and aggregated. Never committed; ``.env.example`` only.
    langfuse_public_key: str | None = None
    langfuse_secret_key: str | None = None

    #: Export toggle. Off still builds and records spans; it only stops them
    #: leaving the process. This is not a way to make an untraced path legal.
    langfuse_export_enabled: bool = True

    #: Short on purpose. A tracing backend that has gone away must cost the run
    #: a couple of seconds, not a couple of minutes; the run is the thing that
    #: matters and the trace is the record of it.
    langfuse_timeout_seconds: float = 5.0

    #: Events buffered before the SDK ships a batch.
    langfuse_flush_at: int = 20

    # ----------------------------------------------------------------------
    # Run budgets
    #
    # Failure detection, not a quality cap. Every figure below is a measured
    # full run multiplied by a headroom factor, so that a correct run never
    # approaches one and a breach means something is genuinely wrong — a loop
    # that will not terminate, a retry storm, a model answering at length
    # forever. Tuning one of these *downward* to control spend is a misuse of
    # the mechanism; the priority contract puts cost third for a reason.
    # ----------------------------------------------------------------------

    #: Tokens across every model call in one triage run, prompt and completion
    #: together.
    run_token_budget: int = 4_000_000

    #: Dollars across one run. Non-zero even though the configured model is
    #: local and free, because the budget must already work on the day the
    #: endpoint moves to a paid one.
    run_cost_budget_usd: float = 25.0

    #: Wall clock for one run. Generous because the local 9B model is slow and
    #: reranking adds ~400 ms per retrieval; a premature breach would convert a
    #: correct slow answer into a failed run, which is the outcome this is
    #: supposed to prevent.
    run_wall_clock_budget_seconds: float = 5400.0

    # ----------------------------------------------------------------------
    # The executive brief page
    #
    # A rendered artefact of a run, not a stage of one. Nothing here can change
    # what was decided — the page formats figures the scoring layer already
    # computed and prose the analyst already wrote, and there is no model call
    # anywhere behind it.
    # ----------------------------------------------------------------------

    #: Where the rendered page is written. ``index.html`` is the current brief
    #: and ``archive/YYYY-MM-DD.html`` is the same bytes kept by date, so that
    #: last week's recommendation can be read back beside the decision somebody
    #: made on it. Under ``dist/`` because it is build output: ignored by git,
    #: regenerated by re-running, and published by the pipeline rather than
    #: committed.
    brief_output_dir: Path = Path("dist/brief")

    #: How many retrieved advisory citations an item needs before the page
    #: calls its evidence "high" confidence, and the floor below which it is
    #: "low".
    #:
    #: Confidence here is a statement about the *evidence*, not about the
    #: analysis: how many independent advisory chunks survived citation
    #: checking for this item. Three is the point at which the claim no longer
    #: rests on a single vendor's wording; one is the minimum that clears the
    #: cite-or-abstain rule at all, so anything under it cannot be presented as
    #: a ranked claim in the first place. Both thresholds are conventions this
    #: project is choosing, and they are here rather than in the renderer so
    #: that a reader who disagrees can find and change them in one place.
    brief_confidence_high_citations: int = 3
    brief_confidence_medium_citations: int = 1

    # ----------------------------------------------------------------------
    # Beta layer — declared so later milestones have a stable place to hang
    # from. Nothing reads these yet. See the ML layer specification (M8).
    # ----------------------------------------------------------------------

    enable_ml_exploit_prediction: bool = False
    ml_model_path: Path | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings, constructed once.

    Cached rather than instantiated at import time so that tests can override
    the environment and call ``get_settings.cache_clear()``.
    """
    return Settings()
