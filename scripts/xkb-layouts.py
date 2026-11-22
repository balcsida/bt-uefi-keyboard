#!/usr/bin/env python3
"""Generate rust/uefi-bt/src/layouts.rs: the keyboard layouts bt-kb-dxe
can type with, from this machine's xkeyboard-config, through libxkbcommon.

    python3 -I scripts/xkb-layouts.py            write the file
    python3 -I scripts/xkb-layouts.py --check    exit 1 if the file differs

For each layout and each key that types a character (USB HID usages
0x04-0x27, 0x2D-0x38 and 0x64), libxkbcommon is asked what the key gives
with each of the 8 combinations of Shift, AltGr (the Right Alt key) and
Caps Lock, by pressing those keys in an xkb_state. So the tables are what
Linux and Wayland give for the same layout (rules evdev, model pc105),
Caps Lock's quirks included (on Czech keyboards it gives capital letters
on the digit row, where Shift gives the digits).

- Dead keys give their accent as a character of its own (dead_circumflex
  gives ^): firmware fields take characters, there is no composing.
- Characters outside the Basic Multilingual Plane, and keys that give
  none, are 0 (no character).
- The US layout keeps two keys as bt-kb-dxe always had them (usage 0x32
  gives # ~, and 0x64 gives \\ |), so that the default doesn't change. Its
  other keys must come out as the driver's hand-written US table (a host
  test in keymap.rs checks that): a check on this script's key table too.
"""

import ctypes
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "rust", "uefi-bt", "src", "layouts.rs")
EVDEV_LST = "/usr/share/X11/xkb/rules/evdev.lst"

# The layouts, US first (the default). XKB names; all of them Latin, so
# that what they type is in the firmware's fonts.
LAYOUTS = [
    "us", "gb", "de", "ch", "fr", "be", "nl", "es", "latam", "pt", "br",
    "it", "se", "fi", "no", "dk", "is", "pl", "cz", "sk", "hu", "si",
    "hr", "ro", "tr",
]

# USB HID usage -> Linux key code (drivers/hid/hid-input.c's table); XKB's
# evdev key codes are these plus 8. 0x31 and 0x32 are the same key to
# Linux (KEY_BACKSLASH): above Enter on ANSI keyboards, left of it on ISO.
KEYS = (
    [(0x04 + i, kc) for i, kc in enumerate(
        [30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44])]
    + [(0x1E + i, 2 + i) for i in range(10)]
    + list(zip(range(0x2D, 0x39), [12, 13, 26, 27, 43, 43, 39, 40, 41, 51, 52, 53]))
    + [(0x64, 86)]
)
assert len(KEYS) == 49
KEY_LEFTSHIFT, KEY_RIGHTALT, KEY_CAPSLOCK = 42, 100, 58

DEAD = {
    "dead_grave": "`", "dead_acute": "´", "dead_circumflex": "^", "dead_tilde": "~",
    "dead_macron": "¯", "dead_breve": "˘", "dead_abovedot": "˙",
    "dead_diaeresis": "¨", "dead_abovering": "˚", "dead_doubleacute": "˝",
    "dead_caron": "ˇ", "dead_cedilla": "¸", "dead_ogonek": "˛",
    "dead_belowdot": ".", "dead_stroke": "/", "dead_abovecomma": "’",
}
US_KEPT = {0x32: ("#", "~"), 0x64: ("\\", "|")}


class RuleNames(ctypes.Structure):
    _fields_ = [(n, ctypes.c_char_p) for n in ("rules", "model", "layout", "variant", "options")]


def xkb():
    lib = ctypes.CDLL("libxkbcommon.so.0")
    lib.xkb_context_new.restype = ctypes.c_void_p
    lib.xkb_context_new.argtypes = [ctypes.c_int]
    lib.xkb_keymap_new_from_names.restype = ctypes.c_void_p
    lib.xkb_keymap_new_from_names.argtypes = [ctypes.c_void_p, ctypes.POINTER(RuleNames), ctypes.c_int]
    lib.xkb_state_new.restype = ctypes.c_void_p
    lib.xkb_state_new.argtypes = [ctypes.c_void_p]
    lib.xkb_state_update_key.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int]
    lib.xkb_state_key_get_utf32.restype = ctypes.c_uint32
    lib.xkb_state_key_get_utf32.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.xkb_state_key_get_one_sym.restype = ctypes.c_uint32
    lib.xkb_state_key_get_one_sym.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.xkb_keysym_get_name.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t]
    for f in ("xkb_state_unref", "xkb_keymap_unref", "xkb_context_unref"):
        getattr(lib, f).argtypes = [ctypes.c_void_p]
    return lib


def titles():
    out, on = {}, False
    with open(EVDEV_LST, encoding="utf-8") as f:
        for line in f:
            if line.startswith("!"):
                on = line.strip() == "! layout"
            elif on and line.strip():
                name, title = line.split(None, 1)
                out[name] = title.strip()
    return out


def layout_table(lib, ctx, name, unmapped):
    names = RuleNames(b"evdev", b"pc105", name.encode(), b"", None)
    keymap = lib.xkb_keymap_new_from_names(ctx, ctypes.byref(names), 0)
    if not keymap:
        raise SystemExit(f"libxkbcommon has no layout {name}")

    def char(shift, altgr, caps, kc):
        state = lib.xkb_state_new(keymap)
        if caps:
            lib.xkb_state_update_key(state, KEY_CAPSLOCK + 8, 1)
            lib.xkb_state_update_key(state, KEY_CAPSLOCK + 8, 0)
        if altgr:
            lib.xkb_state_update_key(state, KEY_RIGHTALT + 8, 1)
        if shift:
            lib.xkb_state_update_key(state, KEY_LEFTSHIFT + 8, 1)
        u = lib.xkb_state_key_get_utf32(state, kc + 8)
        if not u:
            buf = ctypes.create_string_buffer(64)
            lib.xkb_keysym_get_name(lib.xkb_state_key_get_one_sym(state, kc + 8), buf, 64)
            sym = buf.value.decode()
            if sym.startswith("dead_"):
                if sym in DEAD:
                    u = ord(DEAD[sym])
                else:
                    unmapped.add(f"{name}: {sym}")
        lib.xkb_state_unref(state)
        return u if 0x20 <= u <= 0xFFFF and u != 0x7F else 0

    keys = []
    for usage, kc in KEYS:
        # Index: Shift + 2 AltGr + 4 Caps Lock.
        levels = [char(i & 1, i & 2, i & 4, kc) for i in range(8)]
        if name == "us" and usage in US_KEPT:
            plain, shifted = (ord(c) for c in US_KEPT[usage])
            levels = [plain, shifted] * 4
        keys.append((usage, levels))
    lib.xkb_keymap_unref(keymap)
    return keys


def render():
    lib = xkb()
    ctx = lib.xkb_context_new(0)
    title = titles()
    unmapped, parts = set(), []
    for name in LAYOUTS:
        keys = layout_table(lib, ctx, name, unmapped)
        lines = []
        for usage, levels in keys:
            shown = " ".join(chr(c) if c else "-" for c in levels)
            lines.append(f"        [{', '.join(f'0x{c:04X}' for c in levels)}], // {usage:02X} {shown}")
        parts.append(
            f"    Layout {{\n        name: \"{name}\",\n        title: \"{title[name]}\",\n"
            f"        keys: [\n" + "\n".join("    " + l for l in lines) + "\n        ],\n    },\n"
        )
    lib.xkb_context_unref(ctx)
    for u in sorted(unmapped):
        print("note: dead key without a spacing character, gives nothing:", u, file=sys.stderr)
    header = (
        "//! Keyboard layouts for bt-kb-dxe. GENERATED by scripts/xkb-layouts.py from\n"
        "//! xkeyboard-config's layout data through libxkbcommon (rules evdev, model\n"
        "//! pc105); don't edit, run it again. Per key (`keymap::LAYOUT_KEYS`): the\n"
        "//! character for each combination of Shift, AltGr (Right Alt) and Caps\n"
        "//! Lock, at index Shift + 2 AltGr + 4 Caps Lock; 0 for none. Dead keys\n"
        "//! give their accent.\n"
        "//!\n"
        "//! The data comes from xkeyboard-config, whose copyright and permission\n"
        "//! notices are in layouts.COPYING next to this file.\n\n"
        "use crate::keymap::Layout;\n\n"
        "pub static LAYOUTS: &[Layout] = &[\n"
    )
    return header + "".join(parts) + "];\n"


def main():
    text = render()
    if "--check" in sys.argv[1:]:
        current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if current != text:
            print(f"{OUT} isn't what this machine's xkeyboard-config gives", file=sys.stderr)
            sys.exit(1)
        print("layouts.rs is up to date")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {OUT}: {len(LAYOUTS)} layouts")


if __name__ == "__main__":
    main()
