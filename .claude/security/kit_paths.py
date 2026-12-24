"""Which files the agents must never see. Used by guard.py, code.py and sources.py, so the three cannot disagree."""
import re

SECRET = re.compile(r"^\.env(\..+)?$|\.(pem|key|p12|pfx|jks)$|^id_(rsa|ed25519|ecdsa)$", re.I)


def secret(name):
    return bool(SECRET.search(name)) and not name.lower().endswith((".example", ".sample", ".template"))
