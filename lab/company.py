"""The made-up company. Every person, password and address here is fictional."""
import os
import random

DOMAIN = "kestrelbay.example"
SEED = int(os.environ.get("SEED", "0"))
SUBNET = os.environ.get("SUBNET", "10.77.0")       # first three parts of the lab network
DURATION = int(os.environ.get("DURATION", "300"))  # seconds of activity per run

# user: (role, last part of the IP address of their own workstation)
STAFF = {
    "amira": ("hr", 21),
    "bastian": ("hr", 22),
    "carmen": ("finance", 23),
    "dinesh": ("finance", 24),
    "esther": ("engineer", 25),
    "fabio": ("engineer", 26),
    "gwen": ("sales", 27),
    "haruto": ("sales", 28),
    "imani": ("admin", 29),
    "jonas": ("admin", 31),
}
SERVICE = {"svc-backup": ("backup", 10)}
EVERYONE = {**STAFF, **SERVICE}
KIOSK = 30                         # shared computer in the staff room
WIFI = list(range(40, 50))         # staff wifi: no fixed owner
UNKNOWN = list(range(66, 70))      # addresses that belong to no company device

WORDS = ["Harbour", "Lantern", "Pepper", "Granite", "Willow", "Copper", "Meadow", "Saffron"]


def ip(last):
    return f"{SUBNET}.{last}"


def password(user):
    r = random.Random(f"password-{SEED}-{user}")
    return f"{r.choice(WORDS)}{r.randint(100, 999)}!{r.choice(WORDS)}"


def compromised_user():
    """One employee per run whose own workstation the attacker controls.
    The staff generator leaves this person out, so the address is never used twice."""
    r = random.Random(f"compromised-{SEED}")
    return r.choice([u for u, (role, _) in STAFF.items() if role != "admin"])
