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
import os
import secrets
import string
import sys

from wordlist import WORDS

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
    """Return (label, color) for an entropy value in bits."""
    if bits >= 128:
        return "Excellent", C.GREEN
    elif bits >= 80:
        return "Strong", C.GREEN
    elif bits >= 60:
        return "Good", C.YELLOW
    elif bits >= 40:
        return "Fair", C.YELLOW
    else:
        return "Weak", C.RED


def generate_password(length=20, use_upper=True, use_digits=True,
                      use_symbols=True, exclude_ambiguous=False,
                      use_extended=False, min_each=1):
    """Generate a cryptographically secure password.

    Every character is drawn with secrets.choice(). When character classes
    are required, candidates that miss a class are rejected and redrawn, so
    the result is uniform over all valid passwords.
    """
    if length < 1:
        raise ValueError("length must be at least 1")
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

    min_length = sum(minimum for _, minimum in required)
    if length < min_length:
        raise ValueError(
            f"length {length} is too short: at least {min_length} characters "
            f"are needed to include every selected character class"
        )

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


def generate_passphrase(words=6, separator="-", capitalize=False):
    """Generate a passphrase from the EFF large wordlist (7776 words).

    Each word adds log2(7776) ~= 12.9 bits of entropy.
    """
    if words < 1:
        raise ValueError("number of words must be at least 1")
    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]

    passphrase = separator.join(chosen)
    entropy = words * math.log2(len(WORDS))
    return passphrase, entropy


def copy_to_clipboard(text):
    """Copy text to the system clipboard. Returns True on success."""
    import subprocess
    if sys.platform == "win32":
        commands = [["clip"]]
    elif sys.platform == "darwin":
        commands = [["pbcopy"]]
    else:
        commands = [["wl-copy"], ["xclip", "-selection", "clipboard"],
                    ["xsel", "--clipboard", "--input"]]
    for cmd in commands:
        try:
            subprocess.run(cmd, input=text.encode(), check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except (FileNotFoundError, subprocess.CalledProcessError):
            continue
    return False


def cli_generate(args):
    """CLI password generation."""
    quiet = args.quiet
    if not quiet:
        print(f"\n{C.CYAN}{C.BOLD}  Password Generator{C.NC}\n")

    count = args.count
    results = []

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
        results.append(password)

        if quiet:
            print(password)
            continue

        label, color = entropy_rating(entropy)
        if count > 1:
            print(f"  {C.BOLD}[{i+1}]{C.NC} {C.GREEN}{password}{C.NC}")
        else:
            print(f"  {C.GREEN}{C.BOLD}{password}{C.NC}")
        print(f"      Length: {len(password)} | Entropy: {entropy:.1f} bits"
              f" | Strength: {color}{label}{C.NC}")
        print()

    if args.copy:
        if copy_to_clipboard("\n".join(results)):
            if not quiet:
                print(f"  {C.CYAN}Copied to clipboard{C.NC}\n")
        else:
            print("warning: could not copy to clipboard "
                  "(no clipboard tool found)", file=sys.stderr)


def gui_mode():
    """Launch GUI mode."""
    import tkinter as tk
    from tkinter import messagebox, ttk

    def generate():
        try:
            length = int(length_var.get())
            password, charset_size = generate_password(
                length=length,
                use_upper=upper_var.get(),
                use_digits=digits_var.get(),
                use_symbols=symbols_var.get(),
                exclude_ambiguous=no_ambig_var.get(),
            )
        except ValueError as e:
            messagebox.showerror("Invalid length", str(e))
            return
        entropy = calc_entropy(length, charset_size)
        label, _ = entropy_rating(entropy)

        result_var.set(password)
        entropy_label.config(text=f"Entropy: {entropy:.1f} bits | {label}")

    def copy_clipboard():
        root.clipboard_clear()
        root.clipboard_append(result_var.get())

    def generate_phrase():
        try:
            words = int(words_var.get())
            passphrase, entropy = generate_passphrase(
                words=words, separator="-", capitalize=True)
        except ValueError as e:
            messagebox.showerror("Invalid number of words", str(e))
            return
        result_var.set(passphrase)
        label, _ = entropy_rating(entropy)
        entropy_label.config(text=f"Entropy: {entropy:.1f} bits | {label}")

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
    words_var = tk.StringVar(value="6")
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
  python3 passgen.py --passphrase        # 6-word passphrase (~77 bits)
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
    parser.add_argument("-w", "--words", type=int, default=6,
                       help="Number of words in passphrase (default: 6)")
    parser.add_argument("-s", "--separator", default="-",
                       help="Passphrase word separator (default: -)")
    parser.add_argument("--capitalize", action="store_true",
                       help="Capitalize passphrase words")
    parser.add_argument("--copy", action="store_true",
                       help="Copy password to clipboard")
    parser.add_argument("-q", "--quiet", action="store_true",
                       help="Print only the password(s), one per line, "
                            "no header and no colors")
    parser.add_argument("--no-color", action="store_true",
                       help="Disable colored output")
    parser.add_argument("--gui", action="store_true",
                       help="Launch GUI mode")

    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")
    if args.passphrase:
        if args.words < 1:
            parser.error("--words must be at least 1")
    elif not args.gui:
        try:
            generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.no_ambiguous,
                use_extended=args.extended,
            )
        except ValueError as e:
            parser.error(str(e))

    if args.no_color or args.quiet or not sys.stdout.isatty() \
            or os.environ.get("NO_COLOR"):
        C.disable()

    if args.gui:
        gui_mode()
    else:
        cli_generate(args)


if __name__ == "__main__":
    main()
