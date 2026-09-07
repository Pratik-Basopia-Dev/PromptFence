#!/usr/bin/env python3
"""Generate identical pattern sets + input corpora for the Vectorscan-vs-Go benchmark.

All patterns are restricted to the RE2 / Hyperscan common subset:
no backreferences, no lookaround, no capturing-group extraction relied upon.
"""
import os, random

random.seed(1234)
OUT = os.path.dirname(os.path.abspath(__file__))

# ---- Realistic DLP base patterns (Hyperscan- and RE2-compatible) ----
BASE = [
    r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",  # credit card
    r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b",                                   # US SSN
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",                    # email
    r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",                                # IPv4
    r"\bAKIA[0-9A-Z]{16}\b",                                             # AWS access key id
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",   # JWT
    r"\bghp_[0-9A-Za-z]{36}\b",                                          # GitHub PAT
    r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b",                               # Slack token
    r"\bAIza[0-9A-Za-z_-]{35}\b",                                        # Google API key
    r"\bsk-[0-9A-Za-z]{20,60}\b",                                        # OpenAI-style key
    r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b",                              # IBAN
    r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b",                          # MAC address
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",                # private key header
    r"\b(?:AC|SK)[0-9a-fA-F]{32}\b",                                     # Twilio SID
    r"\bglpat-[0-9A-Za-z_-]{20}\b",                                      # GitLab PAT
    r"\bshpat_[0-9A-Fa-f]{32}\b",                                        # Shopify token
    r"\bAADHAAR[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}\b",               # Aadhaar-ish (labelled)
    r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",                                        # India PAN
    r"\b\+?[0-9]{1,3}[-. ]?\(?[0-9]{2,4}\)?[-. ]?[0-9]{3,4}[-. ]?[0-9]{3,4}\b",  # phone
    r"password\s*[=:]\s*[^\s\"']{6,}",                                   # password assignment
]

def synth(i):
    prefix = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(random.randint(3,6)))
    n = random.choice([16, 20, 24, 32, 40])
    cls = random.choice([r"[0-9A-Fa-f]", r"[0-9A-Za-z]", r"[0-9A-Za-z_-]"])
    return rf"\b{prefix}{i}_{cls}{{{n}}}\b"

def make_patterns(count):
    pats = list(BASE)
    i = 0
    while len(pats) < count:
        pats.append(synth(i)); i += 1
    return pats[:count]

for n in (10, 100, 1000, 5000):
    with open(os.path.join(OUT, f"patterns_{n}.txt"), "w") as f:
        f.write("\n".join(make_patterns(n)) + "\n")

# ---- Input corpora (identical bytes fed to both engines) ----
LOREM = ("the quick brown fox jumps over the lazy dog while parsing the contract "
         "clause and reviewing the invoice line items for the quarterly report ")
SECRETS = [
    "4111111111111111", "123-45-6789", "john.doe@example.com", "192.168.1.100",
    "AKIAIOSFODNN7EXAMPLE", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "sk-abcdefghijklmnopqrstuvwxyz012345", "GB33BUKB20201555555555", "ABCDE1234F",
]

def build_corpus(target_bytes):
    buf = []
    size = 0
    j = 0
    while size < target_bytes:
        buf.append(LOREM)
        size += len(LOREM)
        if j % 12 == 0:  # sprinkle a real match roughly every ~12 lorem blocks
            s = SECRETS[j % len(SECRETS)]
            buf.append(" " + s + " ")
            size += len(s) + 2
        j += 1
    return "".join(buf)[:target_bytes]

for label, size in (("prompt", 4*1024), ("mid", 256*1024), ("doc", 4*1024*1024)):
    with open(os.path.join(OUT, f"input_{label}.txt"), "w") as f:
        f.write(build_corpus(size))

print("generated patterns_{10,100,1000,5000}.txt and input_{prompt,mid,doc}.txt")
