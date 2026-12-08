"""Local password analysis helpers. Passwords are not persisted or logged."""
import hashlib
import math
import secrets
import string
import urllib.request
import urllib.error

COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789", "qwerty",
    "qwerty123", "admin", "letmein", "welcome", "iloveyou",
    "abc123", "111111", "000000", "india123"
}
WORDS = [
    "amber", "bamboo", "comet", "delta", "falcon", "garden", "harbor",
    "island", "jungle", "kitten", "lantern", "maple", "nebula", "ocean",
    "pencil", "quartz", "rocket", "sunset", "tiger", "velvet", "willow",
    "xenon", "yellow", "zephyr", "cobalt", "meadow", "orbit", "pepper"
]

def analyze_password(password: str) -> dict:
    if not password:
        return {
            "score": 0, "label": "Not entered", "color": "neutral",
            "entropy_bits": 0, "checks": [], "tips": ["Enter a password to begin."],
            "summary": "Your password is analyzed locally in this app."
        }

    length = len(password)
    categories = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation or c.isspace() for c in password),
    ]
    pool = sum(n for ok, n in zip(categories, [26, 26, 10, 33]) if ok)
    entropy = round(length * math.log2(pool), 1) if pool else 0

    checks = [
        {"name": "At least 12 characters", "passed": length >= 12},
        {"name": "Lowercase and uppercase letters", "passed": categories[0] and categories[1]},
        {"name": "Contains a number", "passed": categories[2]},
        {"name": "Contains a symbol or space", "passed": categories[3]},
        {"name": "No obvious repeated character run", "passed": not any(ch * 3 in password for ch in set(password))},
        {"name": "Not a common password", "passed": password.lower() not in COMMON_PASSWORDS},
    ]

    lower = password.lower()
    pattern_flags = []
    if password.lower() in COMMON_PASSWORDS:
        pattern_flags.append("This is a commonly used password.")
    if any(seq in lower for seq in ("1234", "abcd", "qwerty", "password")):
        pattern_flags.append("It contains a predictable sequence or keyboard pattern.")
    if length < 8:
        pattern_flags.append("It is shorter than 8 characters.")
    if len(set(password)) <= 2 and length >= 6:
        pattern_flags.append("It uses very few different characters.")

    passed = sum(c["passed"] for c in checks)
    score = min(100, max(0, round((passed / len(checks)) * 75 + min(entropy / 100, 1) * 25)))
    if pattern_flags:
        score = min(score, 35)
    if length < 8:
        score = min(score, 25)

    if score >= 80:
        label, color = "Strong", "strong"
    elif score >= 55:
        label, color = "Moderate", "moderate"
    elif score >= 30:
        label, color = "Weak", "weak"
    else:
        label, color = "Very weak", "weak"

    tips = []
    if length < 14:
        tips.append("Aim for 14–20 characters; length is one of the most useful improvements.")
    if not categories[0] or not categories[1]:
        tips.append("Mix uppercase and lowercase letters, or use a long passphrase.")
    if not categories[2]:
        tips.append("Add a number in a way that is not an obvious year or sequence.")
    if not categories[3]:
        tips.append("Add a symbol, or use several unrelated words separated by spaces.")
    if not checks[4]["passed"]:
        tips.append("Avoid repeated characters such as aaa or 111.")
    if not checks[5]["passed"]:
        tips.append("Avoid common passwords and predictable substitutions.")
    if pattern_flags:
        tips.extend(pattern_flags)
    if not tips:
        tips.append("Good result. Use a unique password for every account and store it in a password manager.")

    return {
        "score": score, "label": label, "color": color,
        "entropy_bits": entropy, "checks": checks, "tips": tips,
        "summary": "Local heuristic assessment—not a guarantee that a password is uncrackable."
    }

def generate_passphrase(words: int = 4) -> str:
    words = max(3, min(6, words))
    parts = [secrets.choice(WORDS) for _ in range(words)]
    # Cryptographically secure random number and symbol.
    return "-".join(parts) + str(secrets.randbelow(90) + 10) + secrets.choice("!@#$%")

def check_breach_k_anonymity(password: str) -> dict:
    """Optional Have I Been Pwned range check; full password is never transmitted."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    req = urllib.request.Request(url, headers={"User-Agent": "SecurePasswordAnalyzer/1.0", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=6) as response:
            body = response.read().decode("utf-8", errors="replace")
        for line in body.splitlines():
            parts = line.split(":")
            if len(parts) == 2 and parts[0].strip().upper() == suffix:
                return {"available": True, "found": True, "count": int(parts[1].strip())}
        return {"available": True, "found": False, "count": 0}
    except (urllib.error.URLError, TimeoutError, ValueError):
        return {"available": False, "found": None, "message": "Breach lookup is unavailable. Check your connection and try again."}
