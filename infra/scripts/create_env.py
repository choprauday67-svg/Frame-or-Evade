"""Create .env from .env.example with random secrets. Never overwrites an existing .env."""

import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
target = ROOT / ".env"

if target.exists():
    sys.exit(".env already exists; not touching it.")

text = (ROOT / ".env.example").read_text(encoding="utf-8")
text, count = re.subn(
    r"^(\w*(?:PASSWORD|TOKEN))=CHANGE_ME$",
    lambda m: f"{m[1]}={secrets.token_hex(24)}",
    text,
    flags=re.MULTILINE,
)
target.write_text(text, encoding="utf-8", newline="\n")
print(f"Wrote .env with {count} generated secrets.")
