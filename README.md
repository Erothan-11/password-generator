# Password Generator

![Python](https://img.shields.io/badge/Python_3-3776AB?style=flat-square&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Secure password and passphrase generator with entropy calculation. CLI and GUI modes. Inspired by 1Password/Bitwarden generators — choose complexity, length, character sets and see the real strength of your passwords.

## Features

- **Cryptographically secure** — uses `secrets` module (CSPRNG), not `random`
- **Customizable complexity** — uppercase, digits, symbols, extended chars, exclude ambiguous
- **Entropy calculation** — shows real password strength in bits
- **Passphrase mode** — generate word-based passwords (e.g. `Crystal-Harvest-Dragon-Anchor-Elite`)
- **Batch generation** — generate multiple passwords at once
- **Clipboard support** — copy directly to clipboard (Windows/Mac/Linux)
- **GUI mode** — Tkinter desktop app with all options
- **No external dependencies** — pure Python 3

## Usage

```bash
# Default: 20-char password with full complexity
python3 passgen.py

# Custom length
python3 passgen.py -l 32

# Generate 5 passwords
python3 passgen.py -l 16 -c 5

# Only lowercase + digits (pin-style)
python3 passgen.py -l 8 --no-upper --no-symbols

# Exclude ambiguous characters (0O1lI)
python3 passgen.py --no-ambiguous

# Passphrase mode (6 words, capitalized)
python3 passgen.py --passphrase -w 6 --capitalize

# Copy to clipboard
python3 passgen.py --copy

# GUI mode
python3 passgen.py --gui

# Quiet mode (just the password, for piping)
python3 passgen.py -q
```

## Entropy Guide

| Bits | Rating | Use case |
|---|---|---|
| 128+ | Excellent | Master passwords, encryption keys |
| 80+ | Strong | General accounts, banking |
| 60+ | Good | Low-risk accounts |
| 40+ | Fair | Temporary passwords |
| <40 | Weak | Not recommended |

## GUI

Launch with `python3 passgen.py --gui` — select options, generate, and copy to clipboard with one click.

## Requirements

- Python 3.6+
- No external dependencies

## License

GPL-3.0
