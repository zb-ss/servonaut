"""Redaction service for demo/screenshot mode.

Consistently maps real identifiable data to fake but realistic-looking
data using deterministic hashing so the same input always produces the
same output across the entire session.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
from typing import Any, Iterable, Iterator, Mapping, NamedTuple, Optional

from servonaut.providers import descriptor_for, families, registered
from servonaut.providers.descriptors import BUILTIN_ONLY
from servonaut.services.memory.redaction import default_redactor

logger = logging.getLogger(__name__)

# RFC 5737 documentation IP ranges (safe for public use)
_DOC_NETS = ["192.0.2", "198.51.100", "203.0.113"]

# Realistic fake server name components
_NAME_PREFIXES = [
    # Original 18
    "web", "api", "app", "db", "cache", "worker", "proxy",
    "gateway", "auth", "queue", "monitor", "scheduler",
    "search", "mail", "cdn", "storage", "backup", "deploy",
    # Expanded to 50 — generic, common, non-loaded English tech words
    "build", "run", "task", "job", "pipe", "stream", "relay",
    "node", "edge", "core", "hub", "mesh", "bridge", "link",
    "log", "trace", "metric", "alert", "event", "audit",
    "image", "media", "asset", "graph", "data", "sync",
    "push", "pull", "fetch", "serve",
]
_NAME_SUFFIXES = [
    # Original 12
    "prod", "staging", "dev", "test", "eu", "us", "ap",
    "primary", "replica", "blue", "green", "canary",
    # Expanded to 50 — geographic/tier/role suffixes common in infra naming
    "west", "east", "north", "south", "central",
    "alpha", "beta", "gamma", "delta",
    "main", "backup", "secondary", "tertiary",
    "fast", "slow", "heavy", "light",
    "a", "b", "c", "d",
    "v1", "v2", "v3",
    "internal", "external", "public", "private",
    "shared", "dedicated", "cluster",
]

# Provider labels that say what kind of server a row is, not whose it is:
# demo mode shows them as they are, in any letter case. Includes the labels
# the app itself sets (``custom`` for a custom server without one) and the
# aliases the memory store files servers under.
_PUBLIC_PROVIDERS = frozenset({
    "aws", "ec2", "amazon", "gcp", "azure", "hetzner", "hetzner-robot", "ovh", "ovhcloud",
    "digitalocean", "custom",
}) | frozenset(
    name for family in families() for name in (family, *descriptor_for(family).aliases)
)
# What any other provider label becomes. Only custom servers carry a label
# of their own choosing, and it may name a company; they are custom servers
# whatever the label says, so the stand-in keeps that category.
_CUSTOM_PROVIDER = "custom"

# Fake group names
_GROUPS = [
    "production", "staging", "development", "monitoring",
    "web-servers", "api-servers", "databases", "workers",
]

# Fake key names
_KEY_NAMES = [
    "deploy-key", "prod-key", "staging-key", "dev-key",
    "bastion-key", "service-key", "admin-key", "ci-key",
]

# Fake usernames
_USERNAMES = ["ubuntu", "ec2-user", "admin", "deploy", "root", "centos"]

# Stand-ins for provider account labels, which often name a client or team.
_ACCOUNT_LABELS = [
    "north", "south", "east", "west", "alpha", "bravo", "delta", "echo",
    "harbor", "summit", "meadow", "canyon",
]
# A primary account is named after its provider unless renamed; those labels
# name public taxonomy, not a customer, and stay as they are.
_PROVIDER_ACCOUNT_LABELS = frozenset({"aws", "gcp", "hetzner", "ovh"})
# Environment words identify nobody (the report scrubber leaves them in
# running text too, so table and messages agree).
_GENERIC_ACCOUNT_LABELS = _PROVIDER_ACCOUNT_LABELS | frozenset({
    "prod", "production", "staging", "stage", "dev", "development", "test",
    "testing", "demo", "main", "default", "primary", "secondary", "backup",
})

# ---------------------------------------------------------------------------
# Regex patterns for scrub_stream primitives (compiled once at import time)
# ---------------------------------------------------------------------------

# ARN — replaces account-id component with 000000000000; preserves service/region/rest
_ARN_RE = re.compile(
    r"arn:aws:(?P<service>[a-z0-9\-]+):"
    r"(?P<region>[a-z0-9\-]*):"
    r"(?P<account>\d{12}):"
    r"(?P<rest>[\w\-/:.*?]+)"
)

# Bare 12-digit AWS account ID — negative lookaround prevents 15-digit shredding
# and excludes numbers adjacent to dots (timestamps, request IDs with dots).
_AWS_ACCOUNT_ID_RE = re.compile(r"(?<![\d.])(\d{12})(?![\d.])")

# IPv4 addresses in free-form text (e.g. log output)
_IPV4_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')

# Unix home paths — /home/<user>/ and /Users/<user>/
_HOME_PATH_RE = re.compile(r"(/home/)([^/\s:'\"]+)")
_USERS_PATH_RE = re.compile(r"(/Users/)([^/\s:'\"]+)")

# URLs — host → example.com; query params (often signed tokens) stripped
_URL_RE = re.compile(
    r"(?P<scheme>https?)://(?P<host>[^\s/?#'\"<>]+)(?P<rest>[^\s'\"<>]*)"
)

# CloudWatch log group names — /aws/<svc>/<name>
_LOG_GROUP_RE = re.compile(r"(/aws/[a-z0-9\-]+/)([A-Za-z0-9\-_./]+)")

# ECR hostname — <12-digit-account>.dkr.ecr.<region>.amazonaws.com
# Must be handled BEFORE the bare account_id regex to avoid the dot-boundary
# lookaround accidentally excluding accounts adjacent to dots in this pattern.
_ECR_HOST_RE = re.compile(
    r"\b(\d{12})\.dkr\.ecr\.([a-z0-9\-]+)\.amazonaws\.com\b"
)

# IPv6 addresses — require at least 3 colons ({2,7} groups) to avoid matching
# MAC addresses (aa:bb:cc:dd:ee:ff has only 5 colons with no leading digits of
# this form). Replace with 2001:db8::1 (RFC 3849 documentation prefix).
# Known limitation: very short IPv6 forms like "::1" (loopback) are not matched
# because they contain only 1 colon — see docs/demo-mode.md.
_IPV6_RE = re.compile(
    r"(?<!:)\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b(?!:)"
)
# "::"-compressed IPv6 with a group on the left (2606:4700:4700::1111). The
# plain rule above cuts such an address at the "::" and, when the part it
# sees is all digits, takes it for a clock time. Requiring a hex group right
# before "::" keeps "Foo::bar" and "::error::" out; bare "::1" stays a known
# limitation.
_IPV6_COMPRESSED_RE = re.compile(
    r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}::"
    r"(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?(?![0-9A-Za-z_:])"
)
_IPV6_CIDR_RE = re.compile(
    r"(?<![0-9A-Za-z_:])([0-9a-fA-F:]{2,39})/(\d{1,3})\b"
)

# S3 bucket names — only explicit s3:// URIs (unambiguous).
# Quoted DNS-shaped names are NOT matched: pattern is too broad and matches
# free-form prose such as "hello-world" (Known limitation — see docs/demo-mode.md).
_S3_URI_RE = re.compile(r"s3://([a-z0-9][a-z0-9\-\.]{2,62}[a-z0-9])")

# Email addresses — matches RFC 5321 local-part @ domain.tld forms.
# Applied AFTER redact_url so URL-embedded "user:pass@host" forms are consumed
# first by the URL regex (order matters in scrub_stream pipeline).
# Idempotent: local parts already in _fake_names pass through unchanged.
_EMAIL_RE = re.compile(
    # An apostrophe only between two letters (o'brien): elsewhere it is a quotation mark.
    r"\b((?:[A-Za-z0-9._%+\-]|(?<=[A-Za-z0-9])['’](?=[A-Za-z0-9]))+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"
)


# Dashed-IP host fragments: OVH dedicated / VPS service names look like
# ``ns3141592.ip-51-195-150-236.eu``.  The IPv4 rule cannot see the dashed
# form, so it gets its own rule that reuses the ``redact_ip`` mapping.
_EC2_ID_RE = re.compile(r"\bi-[0-9a-f]{8,17}\b")
_DASHED_IP_RE = re.compile(r"\bip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\b")

# A bare hostname / FQDN on its own: dotted labels and nothing else.  Callers
# also require at least one letter so a pure IPv4 literal never matches.
_BARE_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)+\.?$"
)
_IPV4_WITH_PREFIX_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?$")
_FAKE_HOST_SUFFIX = ".example.com"
# Re-derivations tried for a stand-in id before giving up (see redact_instance_id),
# and how many are tried at one length before a numeric stand-in grows a digit.
_MAX_ID_DERIVATIONS = 1000
_DERIVATIONS_PER_WIDTH = 20
# One whole ARN, the account optional (S3 ARNs have none).
_ARN_VALUE_RE = re.compile(
    r"^arn:(?P<partition>aws[\w-]*):(?P<service>[\w-]*):(?P<region>[\w-]*):"
    r"(?P<account>\d{12})?:(?P<resource>.+)$"
)
# One whole IPv6 address (2-7 colons), optionally with a /prefix.
_IPV6_HOST_RE = re.compile(
    r"^([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(/\d{1,3})?$"
)
_FAKE_IPV6_PREFIX = "2001:db8:"
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


# A fingerprint of an SSH key or certificate authority.  Lower-case
# ``sha256:`` with 64 hex digits is an image digest and is not matched.
_SHA256_RE = re.compile(r"SHA256:(?:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/=])|[A-Za-z0-9+/]{8,42}(?=…))")
# The characters of a fingerprint that a shortened form still shows.
_SHA256_HEAD = 12
# The colon form of an MD5 fingerprint: exactly 16 pairs, so neither a MAC
# address (6 pairs), a SHA-1 fingerprint (20) nor an IPv6 address matches.
_MD5_RE = re.compile(
    r"(?<![0-9A-Za-z])(?<![0-9A-Fa-f]{2}:)((?:MD5:)?)([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){15})"
    r"(?![0-9A-Za-z]|:[0-9A-Fa-f]{2}(?![0-9A-Za-z]))"
)
# An AWS key pair id.
_KEY_PAIR_ID_RE = re.compile(r"key-[0-9a-f]{8,}")
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

# Shapes of vault identifiers.  Not part of ``scrub_stream``: logs are full of
# such strings.  The vault screens ask for them (see ``redact_vault_ids``).
_VAULT_ID_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{64}"
    r"|[0-9a-fA-F]{4}(?:[ -][0-9a-fA-F]{4}){3,}"
    r")(?![0-9A-Za-z])"
)
# Any long run of hex, for sentences a service wrote about a key or an identity.
_LOOSE_HEX_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{8,}(?![0-9A-Za-z])")
# An identifier is told apart by its first characters; a short form is just those.
_ID_HEAD = 8

# Names the app itself gives: hiding them would change ordinary sentences.
_APP_NAMES = frozenset({
    "Personal", "Personal vault", "Team vault", "Vault", "Unnamed", "Unnamed vault",
    "Servonaut", "this computer", "Recovery key", "Identity recovery key",
})
_SHORTEST_NAME = 3
# What the rule for learned names takes for one word.
_WORD_RE = re.compile(r"[\w-]+")
Span = tuple[int, int]
# The rules after the one for learned names, with the group each of them always replaces.
# Group 0 is for a rule that keeps nothing but fixed words ("/home/").
_REPLACED = ((_EMAIL_RE, 0), (_HOME_PATH_RE, 0), (_USERS_PATH_RE, 0), (_LOG_GROUP_RE, 2), (_S3_URI_RE, 1))
# These keep a part of what they match, or leave some of it alone: a region, a clock time, an example address.
_REPLACED_MOSTLY = (_ECR_HOST_RE, _IPV4_RE, _IPV6_COMPRESSED_RE, _IPV6_RE, _SHA256_RE, _MD5_RE)


class _Token(NamedTuple):
    """A piece of text that a later rule has to find in one piece."""

    span: Span
    #: The parts that rule hides, whatever is in them.
    hidden: tuple[Span, ...] = ()
    #: The part that stays as it is: the path of a link.
    path: Span | None = None


def _within(inner: Span, outer: Span | None) -> bool:
    return outer is not None and outer[0] <= inner[0] and inner[1] <= outer[1]


def _cut(one: Span, other: Span) -> bool:
    return one[0] < other[1] and other[0] < one[1] and not _within(one, other) and not _within(other, one)


def _tokens(text: str) -> Iterator[_Token]:
    for pattern, group in _REPLACED:
        yield from (_Token(found.span(), (found.span(group),)) for found in pattern.finditer(text))
    for pattern in _REPLACED_MOSTLY:
        yield from (_Token(found.span()) for found in pattern.finditer(text))
    for link in _URL_RE.finditer(text):
        host, end = link.end("host"), link.end()
        query = min((at for sign in "?#" if (at := text.find(sign, host, end)) >= 0), default=end)
        yield _Token(link.span(), ((link.start(), host), (query, end)), (host, query))


def _groups(names: Iterable[Span], tokens: Iterable[_Token]) -> Iterator[tuple[list[Span], list[_Token]]]:
    """The names with the tokens they may touch: pieces that overlap are in one group."""
    pieces: list[tuple[Span, _Token | None]] = [(name, None) for name in names]
    pieces += [(token.span, token) for token in tokens]
    found: list[Span] = []
    near: list[_Token] = []
    reach = 0
    for span, token in sorted(pieces, key=lambda piece: piece[0]):
        if span[0] >= reach:
            if found:
                yield found, near
            found, near = [], []
        if token is None:
            found.append(span)
        else:
            near.append(token)
        reach = max(reach, span[1])
    if found:
        yield found, near


def _hidden_with(name: Span, tokens: list[_Token]) -> Span | None:
    """What goes together with *name*, so that nothing is left half; None where a later rule hides the name."""
    hiding = next((token.span for token in tokens if any(_within(name, part) for part in token.hidden)), None)
    # Two such pieces that overlap: the rule for one leaves half of the other, so all of it goes.
    if hiding and not any(_cut(token.span, hiding) for token in tokens):
        return None
    start, end = name
    while cut := [
        token.span for token in tokens
        if token.span[0] < end and start < token.span[1]
        and not _within(token.span, (start, end)) and not _within((start, end), token.path)
    ]:
        start, end = min(start, *(span[0] for span in cut)), max(end, *(span[1] for span in cut))
    return start, end


def _hidden_parts(names: Mapping[Span, str], text: str) -> Iterator[tuple[int, int, str]]:
    """Which parts of *text* go, from left to right, and what stands there instead."""
    for found, near in _groups(names, _tokens(text)):
        spans = [(span, names[name]) for name in found if (span := _hidden_with(name, near)) is not None]
        start = end = -1
        fake = ""
        for span, stand_in in sorted(spans):
            if span[0] >= end:
                if end >= 0:
                    yield start, end, fake
                (start, end), fake = span, stand_in
            end = max(end, span[1])
        if end >= 0:
            yield start, end, fake


def is_app_name(name: str) -> bool:
    """Whether *name* is a word of the app, which says nothing about anybody."""
    return name.strip() in _APP_NAMES


def is_learnable_name(name: object) -> bool:
    """Whether *name* is swapped wherever it appears in demo mode."""
    if not isinstance(name, str):
        return False
    plain = name.strip()
    return (
        len(plain) >= (_SHORTEST_NAME if plain.isascii() else 2) and not plain.isdigit() and plain not in _APP_NAMES
        and _EMAIL_RE.fullmatch(plain) is None
    )


def _derived(value: str, alphabet: str, length: int) -> str:
    """*length* characters of *alphabet*, always the same for *value*."""
    out: list[str] = []
    block = 0
    while len(out) < length:
        digest = hashlib.sha256(f"{block}:{value}".encode()).digest()
        out.extend(alphabet[byte % len(alphabet)] for byte in digest)
        block += 1
    return "".join(out[:max(length, 0)])


def _fake_hex(value: str, length: int) -> str:
    # A letter every few digits: a long run of digits would read as an account id.
    return "".join(
        "abcdef"[int(char, 16) % 6] if index % 6 == 2 else char
        for index, char in enumerate(_derived(value, "0123456789abcdef", length))
    )


class LearnedNames:
    """The names and identifiers screens have read, kept in memory only.

    Filled whether or not demo mode is on, so it can be switched on later.
    Nothing here is written to disk or to a log.
    """

    def __init__(self) -> None:
        #: Real name to the kind of stand-in it gets, in the order learned.
        self.names: dict[str, str] = {}
        #: Names too short or too plain to be swapped anywhere: only where they stand in quotation marks.
        self.quoted: dict[str, str] = {}
        self.ids: set[str] = set()
        #: Another way a name is written to the name it shares a stand-in with.
        self.aliases: dict[str, str] = {}
        #: Changes whenever something new was learned.
        self.version = 0
        self._words: set[str] = set()

    def learn(self, kind: str, names) -> None:
        """Remember *names*; *kind* ``"key"`` gets a key stand-in, others a name."""
        for name in names:
            if is_learnable_name(name):
                if name.strip() not in self.names:
                    self.names[name.strip()] = kind
                    self._words.update(_WORD_RE.findall(name))
                    self.version += 1
            elif isinstance(name, str) and name.strip() and name.strip() not in _APP_NAMES:
                self.quoted.setdefault(name.strip(), kind)

    def learn_forms(self, kind: str, forms) -> None:
        """Remember one name in the several ways it is written."""
        primary = None
        for form in forms:
            if not is_learnable_name(form):
                self.learn(kind, [form])
                continue
            plain = form.strip()
            if primary is None:
                primary = plain
            elif plain != primary and plain not in self.names:
                self.aliases[plain] = primary
            self.learn(kind, [plain])

    def has_word(self, stand_in: str) -> bool:
        """Whether *stand_in*, or its last word where it is a path, is a word of a name."""
        return bool(words := _WORD_RE.findall(stand_in)) and words[-1] in self._words

    def learn_ids(self, ids) -> None:
        for value in ids:
            if isinstance(value, str) and len(value) >= _ID_HEAD and value not in self.ids:
                self.ids.add(value)
                self.version += 1


def _hash_int(value: str, modulo: int) -> int:
    """Deterministic hash of a string to an int in [0, modulo)."""
    digest = hashlib.sha256(value.encode()).hexdigest()
    return int(digest[:8], 16) % modulo


def _hash_pick(value: str, choices: list) -> str:
    """Pick a consistent item from a list based on the input string."""
    return choices[_hash_int(value, len(choices))]


# Stand-ins for a connector row's region and type, which are free text.
_CONNECTOR_FIELD_RE = re.compile(r"(?:region|type)-[0-9]{1,2}")


def is_connector_family(descriptor: Any) -> bool:
    """Whether *descriptor* is a connector's: not a provider of the app."""
    return (
        descriptor is not None
        and not descriptor.legacy
        and descriptor.id not in BUILTIN_ONLY
    )


class RedactionService:
    """Replaces identifiable data with fake but realistic equivalents.

    All mappings are deterministic — the same input always produces the
    same output, so the UI looks consistent across screens.
    """

    def __init__(self, learned: Optional[LearnedNames] = None) -> None:
        self._learned = learned if learned is not None else LearnedNames()
        # Stand-ins of learned names, and the pattern that swaps them.
        self._learned_fakes: dict[str, str] = {}
        self._learned_pattern: Optional[tuple[tuple[int, int], Optional[re.Pattern]]] = None
        self._ids_pattern: Optional[tuple[int, re.Pattern]] = None
        # Fingerprint and identifier stand-ins emitted (idempotence).
        self._fake_sha256: set[str] = set()
        self._fake_md5: set[str] = set()
        self._fake_vault_ids: set[str] = set()
        self._ip_cache: dict[str, str] = {}
        self._ipv6_cache: dict[str, str] = {}
        self._name_cache: dict[str, str] = {}
        # Instance ids: real -> fake, plus the set of fakes emitted so a fake
        # fed back in on a re-render is returned unchanged (idempotence).
        self._id_cache: dict[str, str] = {}
        self._fake_ids: set[str] = set()
        self._real_id_by_fake: dict[str, str] = {}
        # Ids known to belong to real servers (see register_real_ids): never
        # handed out as a stand-in, never taken for one.
        self._known_real: set[str] = set()
        # Values the operator typed while demo mode was on (a server added
        # on camera): shown as typed, never hashed. Nothing real is in here
        # unless the operator chose to type it in front of the recorder.
        self._authored: set[str] = set()
        self._counter: int = 0
        # Tracks every fake name ever emitted by redact_name so that
        # a second scrub_stream pass does not re-replace already-fake names
        # (idempotence guarantee for log group and resource name redaction).
        self._fake_names: set[str] = set()
        # Session IPv6 stand-ins emitted by redact_ipv6_address so stream rules keep them intact.
        self._fake_ipv6s: set[str] = set()
        # Stand-ins emitted by redact_dns_label (idempotence, as above).
        self._fake_labels: set[str] = set()
        # Provider account labels: real -> stand-in, the stand-ins emitted,
        # and the labels known to be real (lower-cased).
        self._account_label_cache: dict[str, str] = {}
        self._fake_account_labels: set[str] = set()
        self._real_account_labels: set[str] = set()

    def redact_ip(self, ip: str) -> str:
        """Map a real IP to a documentation-range IP."""
        if not ip or ip == "-" or ip == "N/A":
            return ip
        # Idempotence guard: doc-range IP fed back into redact_ip would re-hash
        # to a DIFFERENT doc-range IP (cache is keyed on original input).
        # Short-circuit so scrub_stream composes safely across re-renders.
        for net in _DOC_NETS:
            if ip.startswith(net + "."):
                return ip
        if ip in self._ip_cache:
            return self._ip_cache[ip]

        net = _DOC_NETS[_hash_int(ip, len(_DOC_NETS))]
        host = _hash_int(ip + "host", 254) + 1
        fake = f"{net}.{host}"
        self._ip_cache[ip] = fake
        return fake

    def keep_as_authored(self, *values: str) -> None:
        """Remember values typed during this demo session so they render as typed."""
        self._authored.update(v for v in values if isinstance(v, str) and v)

    # -- learned names, fingerprints and identifiers ---------------------------

    def use_names(self, learned: LearnedNames) -> None:
        """Swap the names in *learned* from now on."""
        if learned is not self._learned:
            self._learned = learned
            self._learned_pattern = self._ids_pattern = None

    def learn_names(self, kind: str, names) -> None:
        """Have ``scrub_stream`` swap *names* for stand-ins wherever they appear."""
        self._learned.learn(kind, names)

    def _stand_in_for(self, real: str, kind: str) -> str:
        """One stand-in per learned name, never one that is a word of a learned name.

        With the text after it, "prod-key" would else read as a real "prod-key.pem".
        """
        fake = self._learned_fakes.get(real)
        if fake is not None and not self._learned.has_word(fake):
            return fake
        primary = self._learned.aliases.get(real)
        if primary is not None and primary in self._learned.names:
            fake = self._stand_in_for(primary, self._learned.names[primary])
            self._learned_fakes[real] = fake
            return fake
        base = self.redact_key_name(real) if kind == "key" else self.redact_name(real)
        if kind == "server":  # the fleet list shows this one, so it is never numbered
            for name, issued in list(self._learned_fakes.items()):
                if issued == base and self._learned.names.get(name) != "server":
                    del self._learned_fakes[name]
            self._learned_fakes[real] = base
            return base
        taken = set(self._learned_fakes.values()) | self._learned.names.keys()
        # Also those of the fleet, and of servers not swapped yet.
        taken |= {issued for name, issued in self._name_cache.items() if name != real}
        taken |= {self.redact_name(name) for name, of in self._learned.names.items()
                  if of == "server" and name != real}
        fake, number = base, 1
        while fake in taken or self._learned.has_word(fake):
            number += 1
            fake = f"{base}-{number}"
        self._learned_fakes[real] = fake
        self._fake_names.add(fake)
        return fake

    def _names_pattern(self) -> Optional[re.Pattern]:
        key = (self._learned.version, len(self._authored))
        if self._learned_pattern is None or self._learned_pattern[0] != key:
            names = [name for name in self._learned.names if name not in self._authored]
            pattern = None
            if names:
                # Servers first: theirs is the stand-in without a number.
                names.sort(key=lambda name: self._learned.names[name] != "server")
                fakes = [self._stand_in_for(name, self._learned.names[name]) for name in names]
                longest_first = sorted(names, key=len, reverse=True)
                # A stand-in is kept as it is, so a second pass changes nothing.
                kept = "|".join(map(re.escape, sorted(set(fakes), key=len, reverse=True)))
                real = f"(?:{'|'.join(map(re.escape, longest_first))})(?![\\w-])"
                pattern = re.compile(  # looks ahead only: names that overlap are all found
                    rf"(?<![\w-])(?:(?=(?P<keep>(?:{kept})(?![\w-])))(?=(?P<longer>{real})?)|(?=(?P<name>{real})))"
                )
            self._learned_pattern = (key, pattern)
        return self._learned_pattern[1]

    def whole_stand_in(self, kind: str, name: str) -> str:
        """One stand-in for the whole of *name*, whatever it is made of.

        Scrubbing a name as text would keep the words around an address in it.
        The stand-in is the one the screens use where the name can be learned.
        """
        self.learn_names(kind, [name])
        plain = name.strip()
        if plain in self._learned.names:
            return self._stand_in_for(plain, self._learned.names[plain])
        fake = self.redact_key_name(plain) if kind == "key" else self.redact_name(plain)
        self._fake_names.add(fake)
        return fake

    def is_stand_in(self, name: str) -> bool:
        return name.strip() in self._fake_names

    def stand_in_number(self, user_id: object) -> int:
        """Another number for a user's, always the same one."""
        return 100 + _hash_int(f"user {user_id}", 9900)

    def redact_learned_names(self, text: str) -> str:
        """Swap every learned name in *text*: whole words, case as written."""
        if quoted := self._learned.quoted:
            names = "|".join(map(re.escape, sorted(quoted, key=len, reverse=True)))
            text = re.sub(  # in quotation marks, straight or as the screens write them
                f"(?<=[\"“„])(?:{names})(?=[\"“”])",
                lambda match: self.whole_stand_in(quoted[match[0]], match[0]), text)
        pattern = self._names_pattern()
        if pattern is None:
            return text

        names: dict[Span, str] = {}
        kept = 0
        for match in pattern.finditer(text):
            if match["keep"] is not None:
                kept = max(kept, match.end("keep"))
            group = "name" if match["keep"] is None else "longer"
            if match[group] is not None and match.end(group) > kept:  # else it is a part of a stand-in
                names[match.span(group)] = self._learned_fakes[match[group]]
        if not names:
            return text
        out: list[str] = []
        done = 0
        for start, end, fake in _hidden_parts(names, text):
            out += [text[done:start], fake]
            done = end
        return "".join([*out, text[done:]])

    def redact_sha256(self, text: str) -> str:
        """``SHA256:…`` fingerprints as stand-ins of the same length.

        A shortened fingerprint keeps agreeing with the whole one.
        """
        def swap(match: re.Match) -> str:
            value = match.group(0)
            body = value[len("SHA256:"):]
            head = body[:_SHA256_HEAD]
            if value in self._fake_sha256 or f"SHA256:{head}" in self._fake_sha256:
                return value
            fake = (_derived(head, _ALNUM, len(head))
                    + _derived(body, _ALNUM, len(body) - len(head)))
            self._fake_sha256.update((f"SHA256:{fake}", f"SHA256:{fake[:_SHA256_HEAD]}"))
            return f"SHA256:{fake}"

        return _SHA256_RE.sub(swap, text)

    def redact_md5(self, text: str) -> str:
        """MD5 fingerprints (``b7:2f:…``, also after ``MD5:``) as stand-ins of the same shape."""
        def swap(match: re.Match) -> str:
            prefix, pairs = match.group(1), match.group(2).lower()
            if pairs in self._fake_md5:
                return match.group(0)
            digits = _fake_hex(pairs, 32)
            fake = ":".join(digits[at:at + 2] for at in range(0, 32, 2))
            self._fake_md5.add(fake)
            return prefix + fake

        return _MD5_RE.sub(swap, text)

    def redact_key_fingerprint(self, value: str) -> str:
        """A stand-in for a field that holds one key fingerprint, in any form.

        ``SHA256:…`` and MD5 forms get the same stand-in as in free text.
        Other forms (SHA-1 pairs, bare base64 or hex) keep their separators.
        """
        if not value:
            return value
        shown = self.redact_md5(self.redact_sha256(value))
        if shown != value or _MD5_RE.fullmatch(value) or _SHA256_RE.fullmatch(value):
            return shown
        count = sum(char.isalnum() for char in value)
        plain = "".join(char for char in value if char.isalnum())
        if all(char in "0123456789abcdefABCDEF" for char in plain):
            fake = _fake_hex(value, count)
        else:
            fake = _derived(value, _ALNUM, count)
        replacements = iter(fake)
        return "".join(next(replacements) if char.isalnum() else char for char in value)

    def redact_key_id(self, value: str) -> str:
        """A stand-in for a provider's id of an SSH key."""
        if _KEY_PAIR_ID_RE.fullmatch(value):
            return "key-" + _fake_hex(value, len(value) - len("key-"))
        return self.redact_identifier(value)

    def redact_vault_id(self, value: str) -> str:
        """A stand-in of the same shape for one identifier or fingerprint.

        Separators and letter case are kept, and the first characters of the
        stand-in depend only on the first characters of the real one, so a
        short form and the whole identifier agree.
        """
        digits = "".join(char for char in value if char.isalnum()).lower()
        if not digits or digits in self._fake_vault_ids:
            return value
        head = digits[:_ID_HEAD]
        if len(digits) <= _ID_HEAD and head in self._fake_vault_ids:
            return value
        fake = _fake_hex(head, len(head)) + _fake_hex(digits, len(digits) - len(head))
        self._fake_vault_ids.update((fake, fake[:_ID_HEAD]))
        replacements = iter(fake)
        out = []
        for char in value:
            if not char.isalnum():
                out.append(char)
                continue
            new = next(replacements)
            out.append(new.upper() if char.isupper() else new)
        return "".join(out)

    def redact_known_ids(self, text: str) -> str:
        """Swap the identifiers screens have read; other hex strings stay."""
        if not self._learned.ids:
            return text
        if self._ids_pattern is None or self._ids_pattern[0] != self._learned.version:
            known = sorted(self._learned.ids, key=len, reverse=True)
            pattern = re.compile(rf"(?<![0-9A-Za-z])(?:{'|'.join(map(re.escape, known))})(?![0-9A-Za-z])")
            self._ids_pattern = (self._learned.version, pattern)
        return self._ids_pattern[1].sub(lambda match: self.redact_vault_id(match.group(0)), text)

    def redact_vault_ids(self, text: str, *, loose: bool = False) -> str:
        """Identifiers and fingerprints in the text of a vault screen.

        *loose* also takes any run of eight or more hex digits.
        """
        def swap(match: re.Match) -> str:
            return self.redact_vault_id(match.group(0))

        text = _VAULT_ID_RE.sub(swap, self.redact_known_ids(text))
        return _LOOSE_HEX_RE.sub(swap, text) if loose else text

    def redact_name(self, name: str) -> str:
        """Map a real server name to a fake but realistic one."""
        if not name or name == "-" or name in self._authored or name in self._fake_names:
            return name
        if name in self._name_cache:
            return self._name_cache[name]

        prefix = _hash_pick(name, _NAME_PREFIXES)
        suffix = _hash_pick(name + "sfx", _NAME_SUFFIXES)
        num = _hash_int(name + "num", 30) + 1
        fake = f"{prefix}-{suffix}-{num}"
        self._name_cache[name] = fake
        self._fake_names.add(fake)
        return fake

    def redact_instance_id(self, instance_id: str) -> str:
        """Map a real instance ID to a fake one preserving its format.

        Covers AWS ``i-…`` and ``custom-…`` ids, hostname-shaped provider
        service names, OVH Public Cloud composites ``<project>/<instance>``,
        UUIDs and purely numeric ids.  Unknown shapes pass through unchanged.
        Idempotent within a session: a fake fed back in is returned as-is.

        Injective within a session: actions map a stand-in back to the server
        it names, so two ids never share one. When a derived stand-in is
        already taken (hostname stand-ins come from a small space), it is
        derived again with a counter — deterministic for a given order.
        """
        if not instance_id:
            return instance_id
        cached = self._id_cache.get(instance_id)
        if cached is not None:
            return cached
        if instance_id in self._fake_ids and instance_id not in self._known_real:
            return instance_id
        for attempt in range(_MAX_ID_DERIVATIONS):
            fake = self._fake_instance_id(
                instance_id,
                f"#{attempt}" if attempt else "",
                extra_width=attempt // _DERIVATIONS_PER_WIDTH,
            )
            if fake is None:
                return instance_id  # unknown shape: shown as is, never mapped back
            if fake == instance_id:
                continue  # a stand-in must differ from the id it stands for
            if (
                fake not in self._real_id_by_fake
                and fake not in self._id_cache
                and fake not in self._known_real
            ):
                self._register_id(instance_id, fake)
                return fake
        raise RuntimeError("could not derive a unique demo-mode stand-in id")

    def real_ids_seen(self) -> list:
        """Real instance ids given a stand-in this session."""
        return list(self._id_cache)

    def stand_in_count(self) -> int:
        """How many ids have a stand-in (changes when a new one is handed out)."""
        return len(self._id_cache)

    def register_real_ids(self, ids) -> dict:
        """Record ids that belong to real servers, before they are redacted.

        A stand-in is never derived equal to a known real id, and a known
        real id is never mistaken for a stand-in. When a newly known real id
        is already another server's stand-in, that server gets a new one.
        Returns ``{old stand-in: server id}`` for those servers, so rows
        still showing the old stand-in can be redrawn.
        """
        displaced: dict = {}
        for value in ids:
            real = str(value or "")
            if not real or real in self._known_real:
                continue
            self._known_real.add(real)
            owner = self._real_id_by_fake.get(real)
            if owner is not None and owner != real:
                del self._real_id_by_fake[real]
                self._fake_ids.discard(real)
                self._id_cache.pop(owner, None)
                displaced[real] = owner
        for owner in displaced.values():
            self.redact_instance_id(owner)
        return displaced

    def _register_id(self, instance_id: str, fake: str) -> None:
        owner = self._real_id_by_fake.get(fake)
        if owner is not None and owner != instance_id:
            # Guessing here would send an action to the wrong server.
            raise ValueError("demo-mode stand-in id is already in use")
        self._id_cache[instance_id] = fake
        self._fake_ids.add(fake)
        self._real_id_by_fake[fake] = instance_id

    def redact_identifier(self, value: str) -> str:
        """Redact an account-level identifier (project, client or instance id).

        Known id shapes keep their shape through ``redact_instance_id``, so a
        project id matches the project half of the fleet's composite ids.
        An unknown shape, which ``redact_instance_id`` passes through, gets a
        name-shaped stand-in instead of staying in clear.
        """
        if not value or value in self._authored or value in self._fake_names:
            return value
        fake = self.redact_instance_id(value)
        if fake != value or value in self._fake_ids:
            return fake
        return self.redact_name(value)

    def redact_arn_value(self, arn: str) -> str:
        """Redact one ARN: the account and the resource names, not its shape.

        ``arn:aws:iam::<account>:role/Ops`` keeps partition, service,
        region and resource type (``role/``); the account becomes the
        account's stand-in id and each name segment a stand-in name.
        Anything that is not an ARN goes through ``scrub_stream``.
        """
        if not arn:
            return arn
        match = _ARN_VALUE_RE.match(arn.strip())
        if match is None:
            return self.scrub_stream(arn)
        account = match.group("account")
        account = self.redact_identifier(account) if account else ""
        resource = match.group("resource")
        split = re.search(r"[/:]", resource)
        if split is None:
            names = self.redact_name(resource)
            kind = ""
        else:
            kind = resource[:split.end()]
            names = "/".join(
                self.redact_name(part) if part else part
                for part in resource[split.end():].split("/")
            )
        return (
            f"arn:{match.group('partition')}:{match.group('service')}:"
            f"{match.group('region')}:{account}:{kind}{names}"
        )

    def redact_file_path(self, path: str) -> str:
        """Redact a file path whose directory or name identifies a customer.

        Keeps the extension so the stand-in still reads as the kind of file
        it is (a ``.json`` service-account key stays a ``.json`` file).
        """
        if not path or path in self._authored:
            return path
        name = path.rstrip("/").rsplit("/", 1)[-1]
        stem, dot, ext = name.rpartition(".")
        if not dot:
            stem, ext = name, ""
        if path.startswith("~/") and stem in self._fake_names:
            return path
        return f"~/{self.redact_name(stem or name)}{'.' + ext if ext else ''}"

    def redact_secret_reference(self, value: str) -> str:
        """Redact a value that may instead name where it lives.

        ``$ENV_VAR`` and ``file:`` references say nothing about the account
        and help the viewer understand the setting, so they stay; a literal
        value is redacted like an identifier.
        """
        if not value or value.startswith(("$", "file:")):
            return value
        return self.redact_identifier(value)

    def redact_dns_label(self, name: str) -> str:
        """Map a zone-relative DNS record name (``api``, ``mail.eu``) to a fake.

        Record names are usually one label, which no host rule recognises,
        and often name a customer or a project. ``@``, ``*`` and ``_service``
        labels (``_dmarc``, ``_acme-challenge``) are DNS syntax and stay.
        Idempotent within a session: a stand-in fed back in is returned as-is.
        """
        if not name or name in ("-", "@", "*") or name in self._authored:
            return name
        out = []
        for label in name.split("."):
            if not label or label == "*" or label.startswith("_") or label in self._fake_labels:
                out.append(label)
                continue
            fake = f"{_hash_pick(label, _NAME_PREFIXES)}{_hash_int(label + 'label', 90) + 10}"
            self._fake_labels.add(fake)
            out.append(fake)
        return ".".join(out)

    def real_instance_id(self, instance_id: str) -> str:
        """Inverse of ``redact_instance_id`` for fakes emitted this session.

        Anything else (a real id, an empty string) comes back unchanged, so
        callers can apply it unconditionally.
        """
        if not instance_id:
            return instance_id
        return self._real_id_by_fake.get(instance_id, instance_id)

    def _fake_instance_id(
        self, instance_id: str, salt: str = "", extra_width: int = 0,
    ) -> Optional[str]:
        """A stand-in of the same shape, or None for a value shown as is."""
        digest = hashlib.sha256((instance_id + salt).encode()).hexdigest()
        if instance_id.startswith("custom-"):
            return f"custom-{digest[:12]}"
        if instance_id.startswith("i-"):
            return f"i-{digest[:17]}"
        for descriptor in registered():
            # The family is public and says whose server the id names.
            if instance_id.startswith(f"{descriptor.id}-"):
                return f"{descriptor.id}-{digest[:12]}"
        if "/" in instance_id:
            # OVH Public Cloud composite "<project_id>/<instance_id>".
            # Both halves are replaced: a half of an unknown shape gets a
            # hexadecimal stand-in rather than passing through, so no real
            # part of the composite reaches the screen.
            parts = [
                (
                    self._fake_instance_id(part, salt, extra_width)
                    or hashlib.sha256((part + salt).encode()).hexdigest()[: max(8, min(len(part), 32))]
                ) if part else part
                for part in instance_id.split("/")
            ]
            return "/".join(parts)
        if re.fullmatch(r"[0-9a-fA-F]{32}", instance_id):
            # Public Cloud project identifiers are compact hexadecimal IDs.
            return digest[:32]
        if _UUID_RE.match(instance_id):
            return (
                f"{digest[:8]}-{digest[8:12]}-{digest[12:16]}-"
                f"{digest[16:20]}-{digest[20:32]}"
            )
        if instance_id.isdigit():
            # Short numeric ids have few stand-ins of their own length; once
            # those run out the stand-in grows a digit rather than repeat.
            width = len(instance_id) + extra_width
            digits = str(int(digest[:24], 16))
            return digits[:width].rjust(width, "7")
        if (
            "." in instance_id
            and any(c.isalpha() for c in instance_id)
            and _BARE_HOSTNAME_RE.match(instance_id)
        ):
            if instance_id in self._authored or instance_id.endswith(_FAKE_HOST_SUFFIX):
                return None
            return self._fake_hostname(instance_id, salt)
        return None

    def redact_hostname(self, hostname: str) -> str:
        """Map a real hostname/FQDN to a fake one."""
        if not hostname or hostname == "-" or hostname in self._authored:
            return hostname
        # Idempotence guard (mirrors redact_ip): a fake host fed back in on a
        # re-render must not re-hash to a different fake.
        if hostname.endswith(_FAKE_HOST_SUFFIX):
            return hostname
        # A host that is also an instance id (OVH service names) shows the
        # same stand-in everywhere, including a collision-resolved one.
        cached = self._id_cache.get(hostname)
        if cached is not None:
            return cached
        return self._fake_hostname(hostname)

    @staticmethod
    def _fake_hostname(hostname: str, salt: str = "") -> str:
        prefix = _hash_pick(hostname + salt, _NAME_PREFIXES)
        num = _hash_int(hostname + salt, 100) + 1
        return f"{prefix}-{num}{_FAKE_HOST_SUFFIX}"

    def redact_host(self, value: str) -> str:
        """Redact a display value that is a host *by definition*.

        Accepts an IPv4 literal (optionally with a ``/prefix``), a bare
        hostname / FQDN, or free text, and dispatches to ``redact_ip``,
        ``redact_hostname`` or ``scrub_stream`` respectively.

        ``scrub_stream`` deliberately has no bare-hostname rule (it would
        false-positive on ordinary prose), so columns that always hold a
        host -- DNS zones, reverse-DNS targets, provider service names,
        custom-server hosts, instance IP fields -- route through this.
        """
        if not value or value in ("-", "—", "N/A"):
            return value
        stripped = value.strip()
        ip_match = _IPV4_WITH_PREFIX_RE.match(stripped)
        if ip_match:
            return self.redact_ip(ip_match.group(1)) + (ip_match.group(2) or "")
        v6_match = _IPV6_HOST_RE.match(stripped)
        if v6_match:
            return self.redact_ipv6_address(v6_match.group(1)) + (v6_match.group(2) or "")
        if _BARE_HOSTNAME_RE.match(stripped) and any(c.isalpha() for c in stripped):
            return self.redact_hostname(stripped)
        return self.scrub_stream(value)

    def redact_server_hostname(self, hostname: str) -> str:
        """Map a server's host name, which may be one label or an IPv4 address.

        ``redact_host`` leaves a single label as it is.
        """
        if _IPV4_WITH_PREFIX_RE.match(hostname):
            return self.redact_ip(hostname)
        return self.redact_hostname(hostname)

    def redact_key_name(self, key: str) -> str:
        """Map a real SSH key name/path to a fake one."""
        if not key or key == "-" or key in self._authored:
            return key
        fake = _hash_pick(key, _KEY_NAMES)
        if "/" in key:
            return f"~/.ssh/{fake}"
        return fake

    def redact_provider(self, provider: str) -> str:
        """A provider label as demo mode shows it.

        Public taxonomy (AWS, OVH, Hetzner …) passes through, so the
        provider column stays true. Any other label, which only a custom
        server can carry, becomes ``custom``: the stand-in hides the name
        but never turns a custom server into another kind of server.
        """
        if not provider or provider == "-":
            return provider
        label = provider.strip().lower()
        # Providers registered at run time are public names too.
        if label in _PUBLIC_PROVIDERS or any(label == d.id for d in registered()):
            return provider
        return _CUSTOM_PROVIDER

    def redact_group(self, group: str) -> str:
        """Map a real group name to a fake one."""
        if not group or group == "-" or group in self._authored:
            return group
        return _hash_pick(group, _GROUPS)

    def redact_username(self, username: str) -> str:
        """Map a real username to a fake one."""
        if not username or username == "-" or username in self._authored:
            return username
        return _hash_pick(username, _USERNAMES)

    def register_account_labels(self, labels) -> None:
        """Record the configured account labels, before any is redacted.

        A stand-in is never picked equal to a real label, and a real label
        is never mistaken for a stand-in (and shown as it is).
        """
        self._real_account_labels.update(
            str(label).strip().lower() for label in labels if str(label or "").strip()
        )

    def redact_account_label(self, label: str) -> str:
        """Map a provider account label to a stable stand-in.

        Labels often name a client or a team. The default labels of primary
        accounts ("aws", "hetzner", "ovh") are public taxonomy and stay; any
        other label always maps to the same stand-in, and two labels never
        share one, so ``label/name`` references stay distinguishable.
        Environment words ("prod", "staging", ...) identify nobody and stay.
        """
        if not label or label in self._authored:
            return label
        if label in self._fake_account_labels and label.lower() not in self._real_account_labels:
            return label
        if label.strip().lower() in _GENERIC_ACCOUNT_LABELS:
            return label
        cached = self._account_label_cache.get(label.lower())
        if cached is not None:
            return cached
        base = _hash_pick(label.lower(), _ACCOUNT_LABELS)
        fake, number = base, 1
        while (
            fake in self._fake_account_labels
            or fake in _GENERIC_ACCOUNT_LABELS
            or fake in self._real_account_labels
        ):
            number += 1
            fake = f"{base}-{number}"
        self._account_label_cache[label.lower()] = fake
        self._fake_account_labels.add(fake)
        return fake

    def redact_instance(self, instance: dict[str, Any]) -> dict[str, Any]:
        """Redact all identifiable fields in an instance dict (in-place)."""
        if instance.get("name"):
            instance["name"] = self.redact_name(instance["name"])
        if instance.get("id"):
            instance["id"] = self.redact_instance_id(instance["id"])
        # Custom servers copy their host into the IP fields, so these may be
        # FQDNs -- redact_host keeps the IP mapping for real IPs and gives a
        # hostname a hostname-shaped fake instead of hashing it into an IP.
        if instance.get("public_ip"):
            instance["public_ip"] = self.redact_host(instance["public_ip"])
        if instance.get("private_ip"):
            instance["private_ip"] = self.redact_host(instance["private_ip"])
        if instance.get("key_name"):
            instance["key_name"] = self.redact_key_name(instance["key_name"])
        if instance.get("ssh_key"):
            instance["ssh_key"] = self.redact_key_name(instance["ssh_key"])
        shared = instance.get("is_shared") is True
        descriptor = descriptor_for(instance)
        if descriptor is not None and not descriptor.legacy:
            self._redact_contract_fields(instance, descriptor.id)
        if is_connector_family(descriptor):
            self._redact_connector_fields(instance)
        if instance.get("provider") and not shared:
            instance["provider"] = self.redact_provider(instance["provider"])
        if instance.get("group"):
            instance["group"] = self.redact_group(instance["group"])
        if instance.get("account"):
            instance["account"] = self.redact_account_label(instance["account"])
        if instance.get("account_id"):
            instance["account_id"] = self.redact_account_id(str(instance["account_id"]))
        if instance.get("is_hetzner_robot") and instance.get("robot_server_number") is not None:
            number = self.redact_identifier(str(instance["robot_server_number"]))
            instance["robot_server_number"] = number
            instance["provider_id"] = number
        if instance.get("username"):
            instance["username"] = self.redact_username(instance["username"])
        # Hostnames in custom servers (may also be a plain IP)
        if instance.get("host"):
            instance["host"] = self.redact_host(instance["host"])
        # Tags may contain client names
        if instance.get("tags") and isinstance(instance["tags"], dict):
            instance["tags"] = {
                k: self.redact_name(v) for k, v in instance["tags"].items()
            }
        # A custom server's region is its provider label (see
        # CustomServerService.to_instance_dict), so it gets the same stand-in
        # as the provider column; an AWS-style region is public and stays.
        if instance.get("is_custom") and instance.get("region"):
            region = instance["region"]
            if not region.startswith(("us-", "eu-", "ap-", "sa-", "ca-", "me-", "af-")):
                instance["region"] = self.redact_provider(region)
        if shared:
            self._redact_shared_fields(instance)
        return instance

    def _redact_contract_fields(self, instance: dict[str, Any], family: str) -> None:
        """What only a contract provider's row carries (``id`` is already done)."""
        if instance.get("native_id"):
            # The stand-in id without its family, so the two keep agreeing.
            instance["native_id"] = str(instance.get("id") or "").removeprefix(f"{family}-")
        if instance.get("hostname"):
            instance["hostname"] = self.redact_server_hostname(instance["hostname"])

    def _redact_connector_fields(self, instance: dict[str, Any]) -> None:
        """A connector writes what it likes into ``region`` and ``type``."""
        for field in ("region", "type"):
            if instance.get(field):
                instance[field] = self.redact_connector_field(field, instance[field])

    def redact_connector_field(self, field: str, value: str) -> str:
        """The stand-in of a connector row's ``region`` or ``type``."""
        if value in self._authored or _CONNECTOR_FIELD_RE.fullmatch(value):
            return value
        return f"{field}-{_hash_int(value, 30) + 1}"

    def _redact_shared_fields(self, instance: dict[str, Any]) -> None:
        """The team's own fields of a team shared server row.

        The team's name often names a client, so it gets an account-label
        stand-in and the provider column reads ``Team <stand-in>``. The
        recorded instance id maps like any id, so a shared server that is
        also one of the user's own still matches that row in demo mode.
        """
        if instance.get("team_name"):
            instance["team_name"] = self.redact_account_label(instance["team_name"])
        instance["provider"] = f"Team {instance.get('team_name') or ''}".rstrip()
        if instance.get("hostname"):
            instance["hostname"] = self.redact_host(instance["hostname"])
        if instance.get("login_user"):
            instance["login_user"] = self.redact_username(instance["login_user"])
        if instance.get("instance_id"):
            instance["instance_id"] = self.redact_instance_id(str(instance["instance_id"]))

    def redact_instances(self, instances: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Redact all instances in a list."""
        for inst in instances:
            self.redact_instance(inst)
        return instances

    def redact_text(self, text: str) -> str:
        """Redact IPs found in arbitrary text (e.g., log output)."""
        def _replace(match: re.Match) -> str:
            return self.redact_ip(match.group(1))
        return _IPV4_RE.sub(_replace, text)

    def redact_arn(self, text: str) -> str:
        """Replace the account-id component inside ARNs with 000000000000.

        Preserves service, region, and resource segments so the ARN remains
        structurally valid. Only 12-digit accounts are matched to avoid
        false positives.
        """
        def _replace(m: re.Match) -> str:
            return (
                f"arn:aws:{m.group('service')}:{m.group('region')}:"
                f"000000000000:{m.group('rest')}"
            )
        return _ARN_RE.sub(_replace, text)

    def redact_account_id(self, text: str) -> str:
        """Replace bare 12-digit AWS account IDs with 000000000000.

        Negative lookbehind/lookahead prevents replacing longer digit runs
        such as phone numbers or 15-digit GCP project numbers.
        """
        return _AWS_ACCOUNT_ID_RE.sub("000000000000", text)

    def redact_path(self, text: str) -> str:
        """Replace username component in /home/<user>/ and /Users/<user>/ paths."""
        text = _HOME_PATH_RE.sub(r"\1user", text)
        text = _USERS_PATH_RE.sub(r"\1user", text)
        return text

    def redact_url(self, text: str) -> str:
        """Replace hostname in URLs with example.com and strip query strings.

        Path segments are preserved so structure is still visible. Query
        parameters (which often contain signed tokens) are dropped entirely.
        """
        def _replace(m: re.Match) -> str:
            rest = m.group("rest")
            # Strip query and fragment; keep only path
            path = rest.split("?")[0].split("#")[0]
            return f"{m.group('scheme')}://example.com{path}"
        return _URL_RE.sub(_replace, text)

    def redact_log_group(self, text: str) -> str:
        """Replace the log-group name component in /aws/<svc>/<name> patterns.

        The service prefix (lambda, ecs, apigateway …) is preserved so the
        log origin is still identifiable; only the first name component that
        could reveal a project or function name is scrubbed.

        Idempotent: if the name component is already a fake name produced by
        a prior scrub_stream pass, it is returned unchanged.
        """
        def _replace(m: re.Match) -> str:
            name = m.group(2)
            # Idempotence guard: already a fake name → leave it alone
            if name in self._fake_names:
                return m.group(0)
            fake_name = self.redact_name(name)
            return f"{m.group(1)}{fake_name}"
        return _LOG_GROUP_RE.sub(_replace, text)

    def redact_ipv6_address(self, address: str) -> str:
        """Map one whole IPv6 address to a clean RFC 3849 doc-range address.

        The stream rule (``redact_ipv6``) substitutes a constant and leaves
        compressed forms looking malformed; a host column holds exactly one
        address, so it gets a deterministic ``2001:db8:xxxx::yyyy`` instead.
        """
        if not address or address.lower().startswith(_FAKE_IPV6_PREFIX):
            return address
        cached = self._ipv6_cache.get(address)
        if cached is not None:
            return cached
        head = _hash_int(address, 0xFFFF)
        tail = _hash_int(address + "tail", 0xFFFF) + 1
        fake = f"{_FAKE_IPV6_PREFIX}{head:x}::{tail:x}"
        self._ipv6_cache[address] = fake
        self._fake_ipv6s.add(fake.lower())
        return fake

    def redact_ec2_ids(self, text: str) -> str:
        """Replace EC2 instance ids embedded in free text.

        CloudTrail usernames for instance-role sessions, log lines and tool
        output all carry ``i-…`` ids; the fake keeps the id shape and is the
        same one the fleet table shows for that instance.
        """
        if not text:
            return text
        return _EC2_ID_RE.sub(lambda m: self.redact_instance_id(m.group(0)), text)

    def redact_dashed_ip(self, text: str) -> str:
        """Replace ``ip-A-B-C-D`` host fragments with the dashed form of the
        doc-range IP ``redact_ip`` maps ``A.B.C.D`` to (same session mapping,
        so a dashed and a dotted spelling of one host agree on screen)."""
        def _replace(m: re.Match) -> str:
            dotted = ".".join(m.groups())
            return "ip-" + self.redact_ip(dotted).replace(".", "-")
        return _DASHED_IP_RE.sub(_replace, text)

    def redact_ipv6(self, text: str) -> str:
        """Replace IPv6 addresses with the RFC 3849 documentation address.

        Matches groups of 2-7 hex-colon segments (requiring ≥3 colons total)
        to avoid false-positives on MAC addresses (aa:bb:cc:dd:ee:ff) which
        have 5 colons but no leading word boundary matching the ``\b`` anchor
        combined with the {2,7} repetition in the regex.

        Known limitation: loopback ``::1`` and compressed forms with only one
        colon group are not matched — see docs/demo-mode.md.

        Clock times and durations (``19:15:03``, ``1:23:45``) share the
        two-colon digit shape and are left alone: an address is only assumed
        when the match has hex letters or at least three colons.
        """
        def _replace(m: re.Match) -> str:
            value = m.group(0)
            if value.count(":") <= 2 and not re.search(r"[a-fA-F]", value):
                return value
            return "2001:db8::1"

        def _replace_compressed(m: re.Match) -> str:
            value = m.group(0)
            low = value.lower()
            if low in ("2001:db8::", "2001:db8::1") or low in self._fake_ipv6s:
                return value
            return "2001:db8::1"

        def _replace_cidr(m: re.Match) -> str:
            addr, prefix = m.group(1), m.group(2)
            try:
                ipaddress.IPv6Network(m.group(0), strict=False)
            except ValueError:
                return m.group(0)
            low_addr = addr.lower()
            if low_addr in ("2001:db8::", "::") or low_addr in self._fake_ipv6s:
                return m.group(0)
            return f"2001:db8::/{prefix}"

        def _addresses(part: str) -> str:
            part = _IPV6_CIDR_RE.sub(_replace_cidr, part)
            part = _IPV6_COMPRESSED_RE.sub(_replace_compressed, part)
            return _IPV6_RE.sub(_replace, part)

        # An MD5 stand-in is colon-separated hex too: it is not read as an address.
        out, done = [], 0
        for match in _MD5_RE.finditer(text):
            if match.group(2) in self._fake_md5:
                out += (_addresses(text[done:match.start()]), match.group(0))
                done = match.end()
        out.append(_addresses(text[done:]))
        return "".join(out)

    def redact_ecr_host(self, text: str) -> str:
        """Replace the AWS account-ID component in ECR hostnames.

        ``123456789012.dkr.ecr.us-east-1.amazonaws.com`` becomes
        ``000000000000.dkr.ecr.us-east-1.amazonaws.com``.

        Must run BEFORE redact_account_id so the dot-bounded account stays
        in its ECR-specific syntactic context (the bare-account regex has a
        negative dot-lookaround that would otherwise exclude the match).
        """
        return _ECR_HOST_RE.sub(r"000000000000.dkr.ecr.\2.amazonaws.com", text)

    def redact_email(self, text: str) -> str:
        """Replace email addresses with a fake local-part @ example.com.

        The local part (before @) is replaced with a deterministic fake name
        drawn from the same name pool as ``redact_name`` so that the same
        email address always maps to the same fake name within a session.

        The domain is unconditionally replaced with ``example.com``.

        Idempotent: if the local part is already a member of ``_fake_names``
        (i.e. already replaced in a prior scrub pass) it stays — this prevents
        double-substitution in re-render scenarios. The domain goes even then:
        a real address can begin like a stand-in.

        Applied AFTER ``redact_url`` in the ``scrub_stream`` pipeline so that
        URL-embedded credentials (``user:pass@host``) are consumed first.
        """
        def _replace(m: re.Match) -> str:
            local = m.group(1)
            # Idempotence guard: local part already fake → leave it alone.
            fake_local = local if local in self._fake_names else self.redact_name(local)
            return f"{fake_local}@example.com"
        return _EMAIL_RE.sub(_replace, text)

    def whole_email(self, address: str) -> str:
        """The stand-in for *address* alone, also for one the pattern would only find a part of."""
        if _EMAIL_RE.fullmatch(address):
            return self.redact_email(address)
        return f"{self.redact_name(address)}@example.com"

    def redact_resource_name(self, text: str) -> str:
        """Redact S3 bucket names via explicit s3:// URIs only.

        Quoted DNS-shaped bucket names are intentionally excluded: the pattern
        is too broad and matches free-form prose such as "hello-world". Use
        the s3:// URI form in chat / logs to guarantee redaction.
        See docs/demo-mode.md Known Limitations for details.

        Idempotent: if the bucket name is already a fake name produced by a
        prior scrub_stream pass, it is returned unchanged.
        """
        def _replace_uri(m: re.Match) -> str:
            name = m.group(1)
            # Idempotence guard: already a fake name → leave it alone
            if name in self._fake_names:
                return m.group(0)
            fake = self.redact_name(name)
            return f"s3://{fake}"

        text = _S3_URI_RE.sub(_replace_uri, text)
        return text

    def scrub_stream(self, text: str | None, *, honour_kill_switch: bool = True) -> str:
        """Full-pipeline scrubber for any user-visible streamed string.

        Composition order (tested, order matters — see below):
          1. memory.redaction.default_redactor — secrets first (API keys, JWTs …)
          1b. self.redact_learned_names   — names the screens have read
          1c. self.redact_sha256          — SHA256: fingerprints
          1d. self.redact_md5             — MD5 fingerprints (16 hex pairs)
          2. self.redact_text             — IPv4 → RFC 5737 doc-range
          2b. self.redact_dashed_ip       — ip-A-B-C-D fragments, same mapping
          3. self.redact_arn              — ARN account-id → 000000000000
          4. self.redact_account_id       — bare 12-digit AWS account
          5. self.redact_log_group        — /aws/<svc>/<name>
          6. self.redact_url              — host → example.com, query stripped
          7. self.redact_email            — user@domain → fake@example.com
          8. self.redact_path             — /home/<user>/, /Users/<user>/
          9. self.redact_resource_name    — S3 buckets (quoted) + s3:// URI

        Order rationale: secrets before name/IP substitution so embedded keys
        inside URLs are masked first; IPs before hostnames because doc-range
        IPs are explicitly guarded; ARN before account_id so ARN-embedded
        accounts get their in-place replacement, not the bare-account regex.
        URL before email so URL-embedded credentials (user:pass@host) are
        consumed by the URL regex first.

        Args:
            text: Any string. None returns ""; non-str is coerced with str().
            honour_kill_switch: False for callers that must never skip the
                scrub (bug reports), whatever the demo-mode kill switch says.

        Returns:
            Idempotent string — scrub_stream(scrub_stream(s)) == scrub_stream(s).

        Performance:
            ~25–40 µs per 200-char log line; ~5–8 ms per MiB. Safe for
            tail -f streams ≤200 lines/sec inside the 100 ms flush tick.

        Demo-mode guard: CALLER-SIDE. RedactionService has no app reference.
        Each call site uses:
            if self.app.demo_mode and self.app.redaction_service:
                line = self.app.redaction_service.scrub_stream(line)

        Kill switch: SERVONAUT_DEMO_DISABLE_STREAM=1 returns input unchanged.
        """
        if text is None:
            return ""
        if not isinstance(text, str):
            text = str(text)
        if not text:
            return text

        if honour_kill_switch and os.environ.get("SERVONAUT_DEMO_DISABLE_STREAM") == "1":
            return text

        orig = text
        try:
            text = default_redactor(text)
            text = self.redact_learned_names(text)
            text = self.redact_sha256(text)
            text = self.redact_md5(text)
            text = self.redact_text(text)
            text = self.redact_dashed_ip(text)
            text = self.redact_ec2_ids(text)
            text = self.redact_ipv6(text)
            text = self.redact_arn(text)
            text = self.redact_ecr_host(text)
            text = self.redact_account_id(text)
            text = self.redact_log_group(text)
            text = self.redact_url(text)
            text = self.redact_email(text)
            text = self.redact_path(text)
            text = self.redact_resource_name(text)
            return text
        except Exception:
            logger.exception("scrub_stream failed; falling back to redact_text only")
            try:
                return self.redact_text(orig)
            except Exception:
                return "<redaction-error>"
