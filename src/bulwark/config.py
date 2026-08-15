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
    # express reachability by an unauthenticated remote attacker, not the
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
    llm_model: str = "qwen/qwen3.5-9b"

    #: OpenAI-compatible clients require the header to be present even when the
    #: server ignores it, and LM Studio ignores it. This is a placeholder, not
    #: a credential; a real endpoint supplies a real key from the environment.
    llm_api_key: str = "not-a-secret-local-endpoint"

    #: Zero, because a triage claim that changes between two runs over identical
    #: evidence cannot be evaluated and should not be trusted.
    llm_temperature: float = 0.0

    #: Enough for a handful of findings with their reasoning. A response that
    #: runs past this is truncated mid-JSON and is discarded by the parsing
    #: layer, which is the correct outcome — a truncated finding is an uncited
    #: one.
    llm_max_tokens: int = 2048

    #: Generous. A 9B model on local hardware is slow, and a premature timeout
    #: turns a correct answer into a failed run.
    llm_timeout_seconds: float = 180.0

    #: Prompt file under ``agents/prompts/``, referenced by name so the version
    #: in use is recorded in configuration rather than buried in an import.
    researcher_prompt: str = "researcher.v1.md"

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
