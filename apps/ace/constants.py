NEWTOPIA_ECOSYSTEMS = frozenset(
    {"cargo", "gem", "generic", "golang", "maven", "npm", "nuget", "pypi", "upstream"}
)

# OSV ecosystem strings to normalized ecosystem identifiers
OSV_ECOSYSTEM_MAP: dict[str, str] = {
    "maven": "maven",
    "pypi": "pypi",
    "npm": "npm",
    "crates.io": "cargo",
    "go": "golang",
    "rubygems": "gem",
    "nuget": "nuget",
    "packagist": "generic",
    "hex": "generic",
    "pub": "generic",
    "hackage": "generic",
    "bioconductor": "generic",
    "cran": "generic",
    "github actions": "generic",
    "linux": "generic",
}

# From https://pkg.go.dev/std
GO_STDLIB_PACKAGES = frozenset(
    {
        "archive",
        "bufio",
        "builtin",
        "bytes",
        "cmp",
        "compress",
        "container",
        "context",
        "crypto",
        "database",
        "debug",
        "embed",
        "encoding",
        "errors",
        "expvar",
        "flag",
        "fmt",
        "go",
        "hash",
        "html",
        "image",
        "index",
        "internal",
        "io",
        "iter",
        "log",
        "maps",
        "math",
        "mime",
        "net",
        "os",
        "path",
        "plugin",
        "reflect",
        "regexp",
        "runtime",
        "slices",
        "sort",
        "strconv",
        "strings",
        "structs",
        "sync",
        "syscall",
        "testing",
        "text",
        "time",
        "unicode",
        "unique",
        "unsafe",
        "weak",
    }
)

# Default for OSIDB_AFFECTS_CHROMIUM_COMPONENTS (see AffectSettings)
CHROMIUM_NAMES = frozenset(
    {
        "chromium",
        "chromium-browser",
        "chrome",
        "google-chrome",
    }
)

# Chromium workflow constants
CHROMIUM_STATEMENT = (
    "Red Hat Product Security rates the severity of this flaw as determined "
    "by the Google Chrome Security Advisory."
)

CHROMIUM_CVSS_TABLE: dict[str, str] = {
    "CRITICAL": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
    "IMPORTANT": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "MODERATE": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "LOW": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
}

CHROMIUM_MANUAL_TRIAGE_REASON = (
    "Chromium CVEs require manual triage: trackers are not filed automatically."
)

CHROMIUM_STREAMS = [
    ("fedora-all", "chromium"),
    ("epel-all", "chromium"),
]

# Default for OSIDB_AFFECTS_MOZILLA_COMPONENTS (see AffectSettings)
MOZILLA_NAMES = frozenset(
    {
        "firefox",
        "thunderbird",
    }
)

MOZILLA_MANUAL_TRIAGE_REASON = (
    "Firefox and Thunderbird CVEs require manual triage: "
    "ACE does not create affects or file trackers automatically."
)

# Go stdlib workflow constants
GO_STDLIB_BUILDER_PRODUCTS = ["openshift-4", "cnv-4", "ossm-2", "ossm-3"]
GO_STDLIB_BUILDER_PURL = (
    "pkg:oci/openshift-golang-builder-container"
    "?repository_url=registry.redhat.io/openshift-golang-builder-container"
)

# Labels applied by ACE pre-filter
LABEL_AUTO_REJECTED = "auto-rejected"
LABEL_MANUAL_TRIAGE = "manual-triage"
LABEL_AUTO_AFFECTS = "auto-affects"
LABEL_POTENTIAL_REJECTION = "potential-rejection"
