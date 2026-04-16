#!/usr/bin/env python3
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Password Generator - Secure password generation with entropy calculation
Author: Fran Rudes (@Erothan-11)
Usage:
  CLI:  python3 passgen.py [options]
  GUI:  python3 passgen.py --gui
"""

import argparse
import math
import secrets
import string
import sys

# --- Character sets ---
CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!@#$%^&*()_+-=[]{}|;:,.<>?",
    "extended": "~`'\"/\\",
    "ambiguous": "0O1lI",
}

# --- Colors ---
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    BOLD = "\033[1m"
    NC = "\033[0m"

    @staticmethod
    def disable():
        C.RED = C.GREEN = C.YELLOW = C.CYAN = C.BOLD = C.NC = ""


def calc_entropy(length, charset_size):
    """Calculate password entropy in bits."""
    if charset_size <= 0 or length <= 0:
        return 0
    return length * math.log2(charset_size)


def entropy_rating(bits):
    """Rate entropy strength."""
    if bits >= 128:
        return f"{C.GREEN}Excellent{C.NC}", "128+ bits"
    elif bits >= 80:
        return f"{C.GREEN}Strong{C.NC}", "80+ bits"
    elif bits >= 60:
        return f"{C.YELLOW}Good{C.NC}", "60+ bits"
    elif bits >= 40:
        return f"{C.YELLOW}Fair{C.NC}", "40+ bits"
    else:
        return f"{C.RED}Weak{C.NC}", "<40 bits"


def generate_password(length=20, use_upper=True, use_digits=True,
                      use_symbols=True, exclude_ambiguous=False,
                      use_extended=False, min_each=1):
    """Generate a cryptographically secure password."""
    charset = CHARSETS["lower"]
    required = []

    if use_upper:
        charset += CHARSETS["upper"]
        required.append(("upper", min_each))
    if use_digits:
        charset += CHARSETS["digits"]
        required.append(("digits", min_each))
    if use_symbols:
        charset += CHARSETS["symbols"]
        required.append(("symbols", min_each))
    if use_extended:
        charset += CHARSETS["extended"]

    if exclude_ambiguous:
        for ch in CHARSETS["ambiguous"]:
            charset = charset.replace(ch, "")

    # Remove duplicates while preserving order
    seen = set()
    unique_charset = ""
    for ch in charset:
        if ch not in seen:
            seen.add(ch)
            unique_charset += ch
    charset = unique_charset

    # Generate with guaranteed character class representation
    while True:
        password = "".join(secrets.choice(charset) for _ in range(length))

        # Verify requirements
        valid = True
        for chartype, minimum in required:
            type_chars = CHARSETS[chartype]
            if exclude_ambiguous:
                type_chars = "".join(c for c in type_chars if c not in CHARSETS["ambiguous"])
            count = sum(1 for c in password if c in type_chars)
            if count < minimum:
                valid = False
                break

        if valid:
            return password, len(charset)


def generate_passphrase(words=5, separator="-", capitalize=False):
    """Generate a passphrase from common words."""
    # EFF-style word list (subset for portability - no external deps)
    wordlist = [
        "abandon", "ability", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "acid", "across", "adapt", "adjust", "admit",
        "adult", "advance", "advice", "afford", "agenda", "agree", "ahead",
        "airport", "aisle", "alarm", "album", "alert", "alien", "alpha",
        "already", "alter", "always", "amateur", "anchor", "ancient",
        "anger", "angle", "animal", "annual", "answer", "antenna", "apart",
        "apple", "arctic", "arena", "army", "arrow", "artist", "asthma",
        "atom", "auction", "audit", "august", "average", "avocado", "avoid",
        "awake", "awful", "axis", "bacon", "badge", "balance", "bamboo",
        "banana", "banner", "barrel", "basket", "battery", "beach", "beauty",
        "become", "begin", "believe", "bench", "benefit", "betray", "beyond",
        "bicycle", "bitter", "blanket", "blast", "blaze", "bleak", "bless",
        "blind", "blood", "blossom", "blue", "board", "bolt", "bonus",
        "border", "bounce", "brain", "brand", "brave", "bread", "bridge",
        "broken", "bronze", "brush", "bucket", "budget", "bundle", "burden",
        "butter", "cabin", "cable", "cage", "camera", "camp", "canal",
        "cancel", "canvas", "canyon", "capital", "carbon", "carpet", "carry",
        "casino", "castle", "catch", "cattle", "cause", "celery", "cement",
        "census", "cereal", "certain", "chair", "chalk", "chapter", "charge",
        "chase", "cherry", "chicken", "chief", "choice", "chunk", "cinnamon",
        "circle", "citizen", "claim", "clap", "clay", "click", "client",
        "climb", "clinic", "clock", "close", "cloud", "clown", "cluster",
        "coach", "coconut", "collect", "column", "comfort", "comic",
        "common", "company", "concert", "connect", "consider", "control",
        "convince", "copper", "coral", "corner", "cosmic", "cotton", "couch",
        "country", "couple", "course", "cousin", "cover", "crack", "cradle",
        "craft", "crane", "crash", "crater", "crawl", "crazy", "credit",
        "cricket", "crime", "crimson", "crisis", "critic", "crop", "cross",
        "crucial", "cruel", "cruise", "crystal", "culture", "curtain",
        "custom", "cycle", "daddy", "damage", "dance", "danger", "daring",
        "dash", "daughter", "dawn", "debate", "decade", "december", "decide",
        "decline", "default", "defense", "define", "delay", "deliver",
        "demand", "denial", "dentist", "deposit", "depth", "deputy",
        "derive", "desert", "design", "detect", "device", "diamond",
        "diesel", "differ", "digital", "dignity", "dinner", "direct",
        "disease", "dismiss", "display", "divorce", "dizzy", "doctor",
        "dolphin", "domain", "donkey", "donor", "double", "dragon", "drama",
        "drastic", "dream", "drift", "drink", "drought", "drum", "duality",
        "duck", "dumb", "dune", "during", "dust", "dwarf", "dynamic",
        "eager", "eagle", "early", "earth", "easily", "echo", "ecology",
        "economy", "edge", "editor", "educate", "effort", "eight", "either",
        "elbow", "elder", "electric", "elegant", "element", "elephant",
        "elite", "embrace", "emerge", "emotion", "employ", "empty",
        "enable", "endure", "energy", "engine", "enjoy", "enough", "entire",
        "entry", "envelope", "episode", "equal", "erosion", "error",
        "escape", "essay", "eternal", "evoke", "evolve", "exact", "example",
        "excess", "exchange", "excite", "exclude", "execute", "exhaust",
        "exhibit", "exile", "expand", "expect", "expire", "explain",
        "expose", "extend", "extra", "eyebrow", "fabric", "faculty",
        "faint", "faith", "false", "famous", "fancy", "fantasy", "fashion",
        "father", "fatigue", "fault", "favorite", "feature", "february",
        "federal", "fence", "festival", "fetch", "fever", "fiber", "fiction",
        "field", "figure", "filter", "final", "finger", "finish", "fiscal",
        "fitness", "flag", "flame", "flavor", "flight", "flock", "floor",
        "flower", "fluid", "flush", "focus", "follow", "force", "forest",
        "forget", "fortune", "fossil", "foster", "found", "fragile",
        "frame", "frequent", "fresh", "friend", "fringe", "frozen", "fruit",
        "furnace", "fury", "future", "gadget", "galaxy", "gallery",
        "garden", "garlic", "garment", "gather", "gauge", "genius", "gentle",
        "gesture", "giant", "ginger", "giraffe", "glance", "glimpse",
        "globe", "glory", "glove", "goddess", "golden", "gospel", "gossip",
        "govern", "grace", "grain", "grant", "gravity", "grid", "grief",
        "grocery", "group", "guard", "guitar", "habit", "hammer", "hamster",
        "harbor", "harvest", "hawk", "hazard", "health", "height", "helmet",
        "hidden", "highway", "hockey", "holiday", "hollow", "honey",
        "horror", "hospital", "hotel", "humble", "humor", "hundred",
        "hungry", "hunter", "hurdle", "hybrid", "ice", "identify", "ignore",
        "image", "immune", "impact", "impose", "improve", "impulse",
        "include", "income", "index", "infant", "inflict", "inform",
        "initial", "inject", "inmate", "inner", "input", "inquiry",
        "insane", "insect", "inside", "inspire", "install", "intact",
        "interest", "invest", "invite", "iron", "island", "isolate",
    ]

    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]

    passphrase = separator.join(chosen)
    entropy = words * math.log2(len(wordlist))
    return passphrase, entropy


def cli_generate(args):
    """CLI password generation."""
    print(f"\n{C.CYAN}{C.BOLD}  Password Generator{C.NC}\n")

    count = args.count

    for i in range(count):
        if args.passphrase:
            password, entropy = generate_passphrase(
                words=args.words,
                separator=args.separator,
                capitalize=args.capitalize
            )
        else:
            password, charset_size = generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.no_ambiguous,
                use_extended=args.extended,
            )
            entropy = calc_entropy(args.length, charset_size)

        rating, bits_str = entropy_rating(entropy)

        if count > 1:
            print(f"  {C.BOLD}[{i+1}]{C.NC} {C.GREEN}{password}{C.NC}")
        else:
            print(f"  {C.GREEN}{C.BOLD}{password}{C.NC}")

        if not args.quiet:
            print(f"      Length: {len(password)} | Entropy: {entropy:.1f} bits | Strength: {rating}")
            print()

    # Copy to clipboard
    if args.copy and count == 1:
        try:
            import subprocess
            if sys.platform == "win32":
                subprocess.run(["clip"], input=password.encode(), check=True)
            elif sys.platform == "darwin":
                subprocess.run(["pbcopy"], input=password.encode(), check=True)
            else:
                subprocess.run(["xclip", "-selection", "clipboard"],
                             input=password.encode(), check=True)
            print(f"  {C.CYAN}Copied to clipboard{C.NC}\n")
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass


def gui_mode():
    """Launch GUI mode."""
    import tkinter as tk
    from tkinter import ttk

    def generate():
        try:
            length = int(length_var.get())
        except ValueError:
            length = 20

        password, charset_size = generate_password(
            length=length,
            use_upper=upper_var.get(),
            use_digits=digits_var.get(),
            use_symbols=symbols_var.get(),
            exclude_ambiguous=no_ambig_var.get(),
        )
        entropy = calc_entropy(length, charset_size)
        rating_text, bits_str = entropy_rating(entropy)
        # Strip ANSI codes for GUI
        import re
        rating_clean = re.sub(r'\033\[[^m]*m', '', rating_text)

        result_var.set(password)
        entropy_label.config(text=f"Entropy: {entropy:.1f} bits | {rating_clean}")

    def copy_clipboard():
        root.clipboard_clear()
        root.clipboard_append(result_var.get())

    def generate_phrase():
        try:
            words = int(words_var.get())
        except ValueError:
            words = 5
        passphrase, entropy = generate_passphrase(words=words, separator="-", capitalize=True)
        result_var.set(passphrase)
        rating_text, _ = entropy_rating(entropy)
        import re
        rating_clean = re.sub(r'\033\[[^m]*m', '', rating_text)
        entropy_label.config(text=f"Entropy: {entropy:.1f} bits | {rating_clean}")

    root = tk.Tk()
    root.title("Password Generator - @Erothan-11")
    root.geometry("520x380")
    root.resizable(False, False)

    # Title
    tk.Label(root, text="Password Generator", font=("Arial", 16, "bold")).pack(pady=8)

    # Options frame
    opts = ttk.LabelFrame(root, text="Options")
    opts.pack(padx=15, pady=5, fill="x")

    # Length
    tk.Label(opts, text="Length:").grid(row=0, column=0, padx=5, pady=3, sticky="w")
    length_var = tk.StringVar(value="20")
    tk.Entry(opts, textvariable=length_var, width=6).grid(row=0, column=1, padx=5)

    upper_var = tk.BooleanVar(value=True)
    digits_var = tk.BooleanVar(value=True)
    symbols_var = tk.BooleanVar(value=True)
    no_ambig_var = tk.BooleanVar(value=False)

    tk.Checkbutton(opts, text="Uppercase", variable=upper_var).grid(row=0, column=2, padx=5)
    tk.Checkbutton(opts, text="Digits", variable=digits_var).grid(row=0, column=3, padx=5)
    tk.Checkbutton(opts, text="Symbols", variable=symbols_var).grid(row=1, column=2, padx=5)
    tk.Checkbutton(opts, text="No ambiguous", variable=no_ambig_var).grid(row=1, column=3, padx=5)

    # Words for passphrase
    tk.Label(opts, text="Words:").grid(row=1, column=0, padx=5, pady=3, sticky="w")
    words_var = tk.StringVar(value="5")
    tk.Entry(opts, textvariable=words_var, width=6).grid(row=1, column=1, padx=5)

    # Buttons
    btn_frame = tk.Frame(root)
    btn_frame.pack(pady=8)
    tk.Button(btn_frame, text="Generate Password", font=("Arial", 11),
              command=generate, bg="#4EAA25", fg="white").pack(side="left", padx=5)
    tk.Button(btn_frame, text="Generate Passphrase", font=("Arial", 11),
              command=generate_phrase, bg="#3776AB", fg="white").pack(side="left", padx=5)

    # Result
    result_var = tk.StringVar()
    result_entry = tk.Entry(root, textvariable=result_var, font=("Consolas", 13),
                           justify="center", state="readonly", readonlybackground="white")
    result_entry.pack(padx=15, pady=8, fill="x")

    entropy_label = tk.Label(root, text="", font=("Arial", 10))
    entropy_label.pack()

    tk.Button(root, text="Copy to Clipboard", command=copy_clipboard).pack(pady=8)

    # Generate one on start
    generate()
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(
        description="Secure Password Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 passgen.py                      # 20-char password
  python3 passgen.py -l 32               # 32-char password
  python3 passgen.py -l 16 -c 5          # 5 passwords of 16 chars
  python3 passgen.py --passphrase -w 6   # 6-word passphrase
  python3 passgen.py --copy              # Generate and copy to clipboard
  python3 passgen.py --gui               # Launch GUI
        """
    )
    parser.add_argument("-l", "--length", type=int, default=20,
                       help="Password length (default: 20)")
    parser.add_argument("-c", "--count", type=int, default=1,
                       help="Number of passwords to generate (default: 1)")
    parser.add_argument("--no-upper", action="store_true",
                       help="Exclude uppercase letters")
    parser.add_argument("--no-digits", action="store_true",
                       help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true",
                       help="Exclude symbols")
    parser.add_argument("--no-ambiguous", action="store_true",
                       help="Exclude ambiguous characters (0O1lI)")
    parser.add_argument("--extended", action="store_true",
                       help="Include extended symbols (~`'\"/\\)")
    parser.add_argument("--passphrase", action="store_true",
                       help="Generate a passphrase instead")
    parser.add_argument("-w", "--words", type=int, default=5,
                       help="Number of words in passphrase (default: 5)")
    parser.add_argument("-s", "--separator", default="-",
                       help="Passphrase word separator (default: -)")
    parser.add_argument("--capitalize", action="store_true",
                       help="Capitalize passphrase words")
    parser.add_argument("--copy", action="store_true",
                       help="Copy password to clipboard")
    parser.add_argument("-q", "--quiet", action="store_true",
                       help="Only output the password, no extras")
    parser.add_argument("--no-color", action="store_true",
                       help="Disable colored output")
    parser.add_argument("--gui", action="store_true",
                       help="Launch GUI mode")

    args = parser.parse_args()

    if args.no_color:
        C.disable()

    if args.gui:
        gui_mode()
    else:
        cli_generate(args)


if __name__ == "__main__":
    main()
