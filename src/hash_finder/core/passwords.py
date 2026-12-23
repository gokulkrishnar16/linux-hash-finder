"""Offline CSPRNG password / passphrase generator and entropy strength analyzer."""

from __future__ import annotations

import math
import re
import secrets
from dataclasses import dataclass

_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"
_SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/"
_AMBIGUOUS = frozenset("0Ool1I")

# 192 clean, high-clarity words for offline Diceware-style passphrases
_WORDLIST: tuple[str, ...] = (
    "acorn", "anchor", "apple", "apron", "arctic", "armor", "arrow", "aspen",
    "atlas", "autumn", "badge", "bamboo", "banjo", "barrel", "basalt", "beacon",
    "beetle", "bison", "blade", "blizzard", "blossom", "boulder", "branch", "breeze",
    "brick", "bridge", "bronze", "brook", "bucket", "buffalo", "cabin", "cactus",
    "canyon", "carbon", "cargo", "carpet", "castle", "cedar", "chalk", "cider",
    "cipher", "cirrus", "citadel", "cobalt", "coffee", "comet", "compass", "copper",
    "coral", "cosmic", "cotton", "crater", "creek", "crimson", "crystal", "cypress",
    "dagger", "daisy", "dawn", "delta", "desert", "diamond", "dolphin", "dragon",
    "drift", "drizzle", "dynamo", "eagle", "echo", "eclipse", "ember", "emerald",
    "engine", "epoch", "equinox", "falcon", "feather", "fern", "filter", "fjord",
    "flame", "flint", "forest", "fossil", "fox", "frost", "galaxy", "garnet",
    "geyser", "glacier", "granite", "gravel", "griffin", "harbor", "harvest", "hawk",
    "hazel", "hearth", "helium", "helmet", "horizon", "husky", "iceberg", "indigo",
    "iron", "island", "ivory", "jacket", "jade", "jaguar", "jasper", "kernel",
    "kettle", "kestrel", "keystone", "koala", "lagoon", "lantern", "larch", "laser",
    "laurel", "lava", "lemon", "leopard", "lichen", "lilac", "linden", "lotus",
    "lunar", "lynx", "magnet", "mango", "maple", "marble", "meadow", "mercury",
    "meteor", "mint", "mirage", "mist", "monarch", "monolith", "moon", "moss",
    "mountain", "nebula", "nectar", "neon", "nickel", "nimbus", "north", "nutmeg",
    "oak", "oasis", "obsidian", "ocean", "olive", "omega", "onyx", "opal",
    "orbit", "orchid", "oriole", "osprey", "otter", "oxide", "ozone", "panther",
    "paper", "parchment", "pebble", "pelican", "pepper", "phoenix", "pine", "pixel",
    "planet", "plasma", "platinum", "plume", "polar", "poplar", "prism", "pulsar",
    "quartz", "quiver", "rabbit", "radar", "radium", "raven", "redwood", "reef",
    "ridge", "ripple", "river", "robin", "rocket", "ruby", "saffron", "sage",
    "salmon", "sand", "sapphire", "saturn", "scarlet", "sculpt", "sequoia", "shadow",
    "shield", "shimmer", "sierra", "signal", "silver", "slate", "snow", "solar",
    "sonar", "sparrow", "spectrum", "sphere", "spruce", "starlight", "steam", "steel",
    "stone", "storm", "stream", "summit", "sunflower", "sunrise", "surf", "swift",
    "sycamore", "tango", "tempest", "terra", "thistle", "thunder", "tiger", "timber",
    "titan", "topaz", "torch", "torrent", "trail", "tremor", "tundra", "tunnel",
    "turbine", "turtle", "twilight", "typhoon", "umbra", "uranium", "valley", "vapor",
    "vector", "velvet", "vertex", "vortex", "walnut", "wave", "whisper", "willow",
    "wind", "winter", "wolf", "zenith", "zephyr", "zinc", "zodiac", "zonal",
)

_COMMON_WEAK = frozenset(
    {
        "password",
        "123456",
        "12345678",
        "qwerty",
        "abc123",
        "letmein",
        "admin",
        "welcome",
        "iloveyou",
        "passw0rd",
        "root",
        "toor",
        "kali",
    }
)

_SEQUENCES = ("0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm")


@dataclass(frozen=True, slots=True)
class PasswordAnalysis:
    """Offline entropy, strength rating, crack-time estimate, and guidance."""

    length: int
    pool_size: int
    entropy_bits: float
    score: int
    rating: str
    crack_time_estimate: str
    has_upper: bool
    has_lower: bool
    has_digits: bool
    has_symbols: bool
    warnings: tuple[str, ...]
    suggestions: tuple[str, ...]


def _secure_shuffle(chars: list[str]) -> None:
    for idx in range(len(chars) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        chars[idx], chars[swap_idx] = chars[swap_idx], chars[idx]


def generate_password(
    length: int = 20,
    *,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically random password using Python secrets."""
    if length < 4 or length > 256:
        raise ValueError("Password length must be between 4 and 256 characters.")

    buckets: list[str] = []
    for enabled, raw_chars in (
        (use_upper, _UPPER),
        (use_lower, _LOWER),
        (use_digits, _DIGITS),
        (use_symbols, _SYMBOLS),
    ):
        if not enabled:
            continue
        filtered = (
            "".join(ch for ch in raw_chars if ch not in _AMBIGUOUS)
            if exclude_ambiguous
            else raw_chars
        )
        if filtered:
            buckets.append(filtered)

    if not buckets:
        raise ValueError("Select at least one character set to generate a password.")

    combined = "".join(buckets)
    result_chars: list[str] = []

    if length >= len(buckets):
        for bucket in buckets:
            result_chars.append(secrets.choice(bucket))
    while len(result_chars) < length:
        result_chars.append(secrets.choice(combined))

    _secure_shuffle(result_chars)
    return "".join(result_chars)


def generate_passphrase(
    word_count: int = 5,
    *,
    separator: str = "-",
    capitalize: bool = True,
    append_number: bool = True,
) -> str:
    """Generate a Diceware-style passphrase using Python secrets."""
    if word_count < 3 or word_count > 16:
        raise ValueError("Passphrase word count must be between 3 and 16.")

    words: list[str] = []
    for _ in range(word_count):
        word = secrets.choice(_WORDLIST)
        words.append(word.capitalize() if capitalize else word)

    phrase = separator.join(words)
    if append_number:
        phrase += str(secrets.randbelow(90) + 10)
    return phrase


def _format_crack_time(entropy_bits: float) -> str:
    # Conservative offline GPU rig benchmark: 10^10 guesses/second (~10 billion/s)
    if entropy_bits <= 0:
        return "Instant"
    # Half of search space on average = 2^(entropy - 1)
    seconds_log10 = (entropy_bits - 1.0) * math.log10(2.0) - 10.0
    if seconds_log10 < 0:
        return "Instant (< 1 second)"
    if seconds_log10 > 12:
        return "Centuries+"
    seconds = 10.0 ** seconds_log10
    if seconds < 60:
        return f"~{max(1, int(round(seconds)))} seconds"
    minutes = seconds / 60.0
    if minutes < 60:
        return f"~{int(round(minutes))} minutes"
    hours = minutes / 60.0
    if hours < 24:
        return f"~{int(round(hours))} hours"
    days = hours / 24.0
    if days < 365:
        return f"~{int(round(days))} days"
    years = days / 365.25
    if years < 1000:
        return f"~{int(round(years))} years"
    if years < 1_000_000:
        return f"~{int(round(years / 1000))}k years"
    return "Millions of years+"


def _has_sequence(lowered: str) -> bool:
    if len(lowered) < 4:
        return False
    for seq in _SEQUENCES:
        for i in range(len(seq) - 3):
            if seq[i : i + 4] in lowered:
                return True
    return False


def analyze_password(password: str) -> PasswordAnalysis:
    """Estimate offline brute-force entropy, weak patterns, and actionable guidance."""
    if not password:
        return PasswordAnalysis(
            length=0,
            pool_size=0,
            entropy_bits=0.0,
            score=0,
            rating="Empty",
            crack_time_estimate="Instant",
            has_upper=False,
            has_lower=False,
            has_digits=False,
            has_symbols=False,
            warnings=(),
            suggestions=("Type or generate a password to check its strength.",),
        )

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digits = any(c.isdigit() for c in password)
    has_symbols = any(not c.isalnum() and ord(c) < 128 for c in password)
    has_unicode = any(ord(c) >= 128 for c in password)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digits:
        pool += 10
    if has_symbols:
        pool += 32
    if has_unicode:
        pool += 64
    pool = max(pool, 1)

    raw_entropy = len(password) * math.log2(pool)

    # Penalize low unique character ratio, repeated runs, common words, and sequences
    warnings: list[str] = []
    suggestions: list[str] = []
    effective_entropy = raw_entropy

    unique_ratio = len(set(password)) / len(password)
    if len(password) >= 6 and unique_ratio < 0.5:
        effective_entropy *= 0.65
        warnings.append("Many repeated characters reduce effective randomness.")

    if re.search(r"(.)\1{3,}", password):
        effective_entropy = max(8.0, effective_entropy - 16.0)
        warnings.append("Contains 4 or more identical characters in a row.")

    lowered = password.lower()
    if lowered in _COMMON_WEAK or any(w in lowered for w in ("password", "qwerty", "123456")):
        effective_entropy = min(effective_entropy, 18.0)
        warnings.append("Matches a commonly leaked password pattern.")

    if _has_sequence(lowered):
        effective_entropy = max(8.0, effective_entropy - 14.0)
        warnings.append("Contains sequential keyboard or alphabet characters.")

    if len(password) < 12:
        suggestions.append("Use at least 14 characters for strong offline resistance.")
    if sum((has_upper, has_lower, has_digits, has_symbols)) < 3:
        suggestions.append("Mix uppercase, lowercase, numbers, and symbols (or use a 5-word passphrase).")
    if not suggestions and warnings:
        suggestions.append("Avoid dictionary words, sequences, or repeated patterns.")

    effective_entropy = round(max(0.0, effective_entropy), 1)

    if effective_entropy < 35:
        rating = "Very Weak"
    elif effective_entropy < 55:
        rating = "Weak"
    elif effective_entropy < 75:
        rating = "Fair"
    elif effective_entropy < 100:
        rating = "Strong"
    else:
        rating = "Very Strong"

    score = min(100, int(round((effective_entropy / 110.0) * 100)))

    return PasswordAnalysis(
        length=len(password),
        pool_size=pool,
        entropy_bits=effective_entropy,
        score=score,
        rating=rating,
        crack_time_estimate=_format_crack_time(effective_entropy),
        has_upper=has_upper,
        has_lower=has_lower,
        has_digits=has_digits,
        has_symbols=has_symbols,
        warnings=tuple(warnings),
        suggestions=tuple(suggestions),
    )
