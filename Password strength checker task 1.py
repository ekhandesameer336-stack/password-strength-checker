#!/usr/bin/env python3
"""Password Strength Checker.

Scores a password from 0 to 100, classifies it, and explains how to improve it.
Passwords are never printed, stored or sent anywhere.
"""

import getpass
import re
import string
from dataclasses import dataclass, field

MIN_LENGTH = 8           # anything shorter is always "Very Weak"
RECOMMENDED_LENGTH = 12

# A small sample. For real use, load a large breached-password list.
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "sunshine", "princess", "login", "passw0rd", "qwerty123",
}

# Undo common substitutions, so "P@ssw0rd" is recognised as "password".
LEET_MAP = str.maketrans("@4301!$57", "aaeoiisst")

SEQUENCES = (
    string.ascii_lowercase, string.digits,
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
)


@dataclass
class Result:
    score: int
    rating: str
    checks: dict
    feedback: list = field(default_factory=list)


def is_common(password: str) -> bool:
    """True if the password is a common one, even if lightly disguised."""
    lowered = password.lower()
    # Also try without trailing digits/symbols, e.g. "Welcome2024!"
    stem = re.sub(r"[\W\d_]+$", "", lowered)
    candidates = {lowered, stem, lowered.translate(LEET_MAP),
                  stem.translate(LEET_MAP)}
    return bool(candidates & COMMON_PASSWORDS)


def has_sequence(password: str, size: int = 4) -> bool:
    """Detect runs such as 'abcd', '4321' or 'qwer'."""
    lowered = password.lower()
    for seq in SEQUENCES:
        for direction in (seq, seq[::-1]):
            for i in range(len(direction) - size + 1):
                if direction[i:i + size] in lowered:
                    return True
    return False


def has_repeats(password: str) -> bool:
    """Detect 'aaa' style runs or a whole repeated block like 'abcabcabc'."""
    return bool(re.search(r"(.)\1\1", password)
                or re.fullmatch(r"(.+?)\1+", password))


def rate(score: int) -> str:
    if score < 30:
        return "Very Weak"
    if score < 50:
        return "Weak"
    if score < 70:
        return "Moderate"
    if score < 90:
        return "Strong"
    return "Very Strong"


def evaluate_password(password: str) -> Result:
    length = len(password)
    checks = {
        f"At least {RECOMMENDED_LENGTH} characters": length >= RECOMMENDED_LENGTH,
        "Uppercase letter": any(c.isupper() for c in password),
        "Lowercase letter": any(c.islower() for c in password),
        "Number": any(c.isdigit() for c in password),
        # Spaces and symbols both count as special characters.
        "Special character": any(not c.isalnum() for c in password),
    }
    feedback = []

    # Length: up to 60 points (3 per character, capped at 20 characters).
    score = min(length, 20) * 3
    # Variety: 10 points per character type, up to 40.
    score += 10 * sum(list(checks.values())[1:])

    if length < RECOMMENDED_LENGTH:
        feedback.append(f"Make it at least {RECOMMENDED_LENGTH} characters long "
                        "(16 or more is even better).")
    tips = {
        "Uppercase letter": "Add an uppercase letter (A-Z).",
        "Lowercase letter": "Add a lowercase letter (a-z).",
        "Number": "Add a number (0-9).",
        "Special character": "Add a special character (e.g. ! # % & * or a space).",
    }
    # A long passphrase is strong without every character type.
    if length < 16:
        feedback += [tip for name, tip in tips.items() if not checks[name]]

    # Penalties for predictable patterns.
    if has_sequence(password):
        score -= 20
        feedback.append("Avoid sequences such as 'abcd', '1234' or 'qwer'.")
    if has_repeats(password):
        score -= 20
        feedback.append("Avoid repeated characters or blocks ('aaa', 'abcabc').")
    if re.search(r"(19|20)\d{2}", password):
        score -= 10
        feedback.append("Avoid years; birth years and dates are easy to guess.")

    # Hard limits: these override whatever the points say.
    if length < 16 and re.fullmatch(r"[A-Za-z]+[\d\W_]+", password):
        score = min(score, 45)
        feedback.append("Avoid the 'word + numbers/symbols' pattern; "
                        "attackers try it early.")
    if length < MIN_LENGTH:
        score = min(score, 25)
        feedback.insert(0, f"Passwords under {MIN_LENGTH} characters are unsafe.")
    if is_common(password):
        score = min(score, 10)
        feedback.insert(0, "This is based on a very common password. "
                           "Choose something completely different.")

    score = max(0, min(score, 100))
    return Result(score, rate(score), checks, feedback)


def display(result: Result) -> None:
    filled = result.score // 5
    print(f"\nStrength: {result.rating}")
    print(f"Score:    [{'#' * filled}{'-' * (20 - filled)}] {result.score}/100\n")

    for name, passed in result.checks.items():
        print(f"  [{'PASS' if passed else 'MISS'}] {name}")

    if result.feedback:
        print("\nHow to improve:")
        for tip in result.feedback:
            print(f"  - {tip}")
    else:
        print("\nNo obvious weaknesses found.")

    print("\nTip: use a unique password for each account, keep them in a "
          "password manager, and turn on multi-factor authentication.\n")


def main() -> None:
    print("=== Password Strength Checker ===")
    print("Input is hidden. Press Enter on an empty line to quit.")
    try:
        while True:
            password = getpass.getpass("\nEnter a password: ")
            if not password:
                break
            display(evaluate_password(password))
    except (KeyboardInterrupt, EOFError):
        print()
    print("Goodbye!")


if __name__ == "__main__":
    main()
