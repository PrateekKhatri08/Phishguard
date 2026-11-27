"""PhishGuard rule-based URL analysis.

The URL is treated as text only. It is parsed and scored, never visited.
Weights follow the project presentation and are preliminary (need calibration).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
LONG_URL_LIMIT = 75
SUBDOMAIN_LIMIT = 3

LOW_MAX = 29      # 0-29   Low
MEDIUM_MAX = 59   # 30-59  Medium, 60-100 High

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "bl.ink",
}

KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "account", "accounts",
    "banking", "confirm", "password", "suspend", "suspended", "urgent",
    "wallet", "billing", "unlock", "validate", "otp", "kyc",
}

# brand token -> official registered domains
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in"},
    "microsoft": {"microsoft.com"},
    "apple": {"apple.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com"},
    "paytm": {"paytm.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
}

TWO_LEVEL_SUFFIXES = {
    "co.uk", "co.in", "org.in", "net.in", "ac.in", "gov.in", "com.au",
    "co.jp", "com.br", "co.nz", "com.sg",
}

LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


class InvalidURLError(ValueError):
    """Raised when the input cannot be treated as a web URL."""


@dataclass
class Reason:
    rule: str
    points: int
    detail: str


@dataclass
class ScanResult:
    url: str
    host: str
    score: int
    level: str
    reasons: list
    breakdown: list
    recommendations: list
    disclaimer: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- validation

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Decimal (3232235777) and hex (0xC0A80001) forms that browsers also accept.
    if re.fullmatch(r"\d{1,10}", host) and int(host) < 2 ** 32:
        return True
    return bool(re.fullmatch(r"0x[0-9a-f]{1,8}", host))


def _valid_hostname(host: str) -> bool:
    host = host.rstrip(".")
    if "." not in host or len(host) > 253:
        return False
    for label in host.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if not re.fullmatch(r"[a-z0-9-]+", label) or label[0] == "-" or label[-1] == "-":
            return False
    return True


def normalize_url(raw):
    """Validate and normalize input. Returns (normalized_url, parsed, host)."""
    if not isinstance(raw, str):
        raise InvalidURLError("Enter the URL as text.")
    url = raw.strip()
    if not url:
        raise InvalidURLError("Paste a URL to scan.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURLError(f"That URL is longer than {MAX_URL_LENGTH} characters.")
    if re.search(r"\s", url) or any(ord(c) < 32 for c in url):
        raise InvalidURLError("A URL cannot contain spaces or control characters.")

    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise InvalidURLError("Only http and https links can be analyzed.")
    else:
        # "javascript:..." or "mailto:..." are schemes; "example.com:8080" is host:port.
        if re.match(r"^[a-z][a-z0-9+.\-]*:(?!\d)", url, re.I):
            raise InvalidURLError("Only http and https links can be analyzed.")
        url = "http://" + url

    try:
        parsed = urlparse(url)
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        raise InvalidURLError("That URL is not formatted correctly.") from None

    if not host or not (_is_ip(host) or _valid_hostname(host)):
        raise InvalidURLError("That doesn't look like a valid web address. Check the domain name.")
    return url, parsed, host.rstrip(".")


# ------------------------------------------------------------ feature helpers

def _registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _subdomain_count(host: str, registered: str) -> int:
    return len(host.split(".")) - len(registered.split("."))


def _tokens(text: str) -> set:
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _edit_distance(a: str, b: str) -> int:
    """Levenshtein distance: the fewest single-character edits to turn a into b."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brand_typo(token: str, registered: str):
    """Return the brand a token is a near-miss spelling of (e.g. gooogle -> google), else None."""
    if len(token) < 5:
        return None
    normalized = token.translate(LOOKALIKE)
    for brand, official in BRANDS.items():
        if len(brand) < 6 or registered in official:
            continue
        limit = 1 if len(brand) <= 8 else 2
        if 0 < _edit_distance(normalized, brand) <= limit:
            return brand
    return None


def url_breakdown(url: str, parsed, host: str) -> list:
    """Split the URL into labelled parts. The parts joined together equal the URL exactly."""
    scheme, _, after = url.partition("://")
    netloc = parsed.netloc
    rest = after[len(netloc):]
    userinfo, at, hostport = netloc.rpartition("@")
    if hostport.startswith("["):
        end = hostport.find("]") + 1
        host_part, port_part = hostport[:end], hostport[end:]
    elif ":" in hostport:
        host_part, _, port = hostport.rpartition(":")
        port_part = ":" + port
    else:
        host_part, port_part = hostport, ""

    segments = [("scheme", scheme + "://")]
    if at:
        segments.append(("userinfo", userinfo + "@"))
    bare = host_part.rstrip(".")
    trailing = host_part[len(bare):]
    if _is_ip(host):
        segments.append(("ip", host_part))
    else:
        registered = _registered_domain(bare.lower())
        cut = len(bare) - len(registered)
        if cut > 0:
            segments.append(("subdomain", bare[:cut]))
        segments.append(("domain", bare[cut:] + trailing))
    if port_part:
        segments.append(("port", port_part))
    if rest:
        segments.append(("path", rest))
    return [{"part": p, "text": t} for p, t in segments if t]


def _misleading_domain(host, registered, userinfo):
    """Group the deceptive-domain signals into one rule (capped at 20)."""
    findings = []
    main_label = registered.split(".")[0]

    if any(label.startswith("xn--") for label in host.split(".")):
        findings.append((10, "Punycode (xn--) domain can hide look-alike characters"))

    for token in re.split(r"[.\-]", host):
        normalized = token.translate(LOOKALIKE)
        for brand, official in BRANDS.items():
            if normalized == brand and registered not in official:
                if token == brand:
                    findings.append((20, f"Brand name \"{brand}\" appears in the host, but the domain is {registered}"))
                else:
                    findings.append((20, f"\"{token}\" imitates the brand \"{brand}\" using digit substitution"))

    for token in re.split(r"[.\-]", host):
        brand = _brand_typo(token, registered)
        if brand:
            findings.append((20, f"\"{token}\" looks like a misspelling of the brand \"{brand}\""))

    if main_label.count("-") >= 2 or ("-" in main_label and _tokens(main_label) & KEYWORDS):
        findings.append((5, "Hyphenated domain name (e.g. secure-login-example)"))
    elif re.search(r"[a-z]\d[a-z]", main_label):
        findings.append((5, "Digit mixed inside a word in the domain name"))

    if userinfo and "." in userinfo:
        findings.append((15, "Text before the @ imitates a domain name"))

    if not findings:
        return None
    # Count each distinct message once, then cap the whole rule at 20.
    seen, unique = set(), []
    for pts, msg in findings:
        if msg not in seen:
            seen.add(msg)
            unique.append((pts, msg))
    points = min(20, sum(p for p, _ in unique))
    return points, "; ".join(m for _, m in unique)


def classify(score: int) -> str:
    if score <= LOW_MAX:
        return "Low"
    if score <= MEDIUM_MAX:
        return "Medium"
    return "High"


RECOMMENDATIONS = {
    "Low": [
        "No strong warning signs were found, but this is not a guarantee of safety.",
        "For logins and payments, type the site's address yourself or use a saved bookmark.",
    ],
    "Medium": [
        "Do not enter passwords, OTPs or card details until you have checked the domain.",
        "Read the domain name carefully: the real site is the part just before the first single slash.",
        "If the link came in a message, confirm it with the sender through another channel.",
    ],
    "High": [
        "Do not open this link or enter any information on it.",
        "If it claims to be from your bank or employer, contact them through their official app or number.",
        "Report it as phishing to your email or messaging provider (in India: cybercrime.gov.in).",
    ],
}

DISCLAIMER = (
    "This score is an indicator, not proof. PhishGuard can miss sophisticated phishing and can "
    "raise false alarms. HTTPS alone does not prove a site is trustworthy. The URL was analyzed "
    "as text only and was never visited."
)


# ------------------------------------------------------------------- scoring

def analyze_url(raw: str) -> ScanResult:
    url, parsed, host = normalize_url(raw)
    reasons: list[Reason] = []

    def add(rule: str, points: int, detail: str) -> None:
        reasons.append(Reason(rule, points, detail))  # each rule fires at most once

    ip_host = _is_ip(host)
    registered = host if ip_host else _registered_domain(host)
    userinfo = parsed.netloc.rpartition("@")[0] if "@" in parsed.netloc else ""

    if ip_host:
        add("ip_host", 25, f"The site uses an IP address ({host}) instead of a domain name.")
    if "@" in parsed.netloc:
        add("at_symbol", 20, "The URL contains @. Browsers go to the part after it, not the part before.")
    if not ip_host:
        subs = _subdomain_count(host, registered)
        if subs > SUBDOMAIN_LIMIT:
            add("subdomains", 15, f"The host has {subs} subdomains, which can bury a brand name in the address.")
    if len(url) > LONG_URL_LIMIT:
        add("long_url", 10, f"The URL is {len(url)} characters long (limit {LONG_URL_LIMIT}); long URLs can hide the real destination.")
    if host in SHORTENERS:
        add("shortener", 10, f"{host} is a link shortener, so the final destination is hidden.")

    found = sorted(_tokens(f"{host} {parsed.path} {parsed.query} {userinfo}") & KEYWORDS)
    if found:
        add("keywords", 10 if len(found) >= 2 else 5,
            "Urgent or credential-style words found: " + ", ".join(found) + ".")

    if not ip_host:
        mis = _misleading_domain(host, registered, userinfo)
        if mis:
            add("misleading_domain", mis[0], mis[1] + ".")
    elif userinfo and "." in userinfo:
        add("misleading_domain", 15, "Text before the @ imitates a domain name.")

    score = min(sum(r.points for r in reasons), 100)
    level = classify(score)
    return ScanResult(
        url=url,
        host=host,
        score=score,
        level=level,
        reasons=[asdict(r) for r in reasons],
        breakdown=url_breakdown(url, parsed, host),
        recommendations=RECOMMENDATIONS[level],
        disclaimer=DISCLAIMER,
    )
