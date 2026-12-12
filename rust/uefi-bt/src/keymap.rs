//! HID keyboard usages to UEFI keys, with modifiers, lock keys and key
//! repeat, the way UsbKbDxe does it: US layout, repeat after 500 ms and
//! then every 20 ms, Ctrl+letter left to the Simple Text Input layer.
//! Unlike UsbKbDxe, Enter, Esc and the function keys don't repeat (see
//! [`repeats`]).
//!
//! Pure logic, no UEFI calls, so it is tested on the host.

/// UEFI scan codes.
pub mod scan {
    pub const NULL: u16 = 0x00;
    pub const UP: u16 = 0x01;
    pub const DOWN: u16 = 0x02;
    pub const RIGHT: u16 = 0x03;
    pub const LEFT: u16 = 0x04;
    pub const HOME: u16 = 0x05;
    pub const END: u16 = 0x06;
    pub const INSERT: u16 = 0x07;
    pub const DELETE: u16 = 0x08;
    pub const PAGE_UP: u16 = 0x09;
    pub const PAGE_DOWN: u16 = 0x0A;
    pub const F1: u16 = 0x0B;
    pub const F10: u16 = 0x14;
    pub const F11: u16 = 0x15;
    pub const F12: u16 = 0x16;
    pub const ESC: u16 = 0x17;
    pub const PAUSE: u16 = 0x48;
    pub const F13: u16 = 0x68;
}

/// A UEFI scan code's name, for logs.
pub fn scan_name(code: u16) -> Option<&'static str> {
    const F: [&str; 12] = ["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12"];
    const F13: [&str; 12] = ["F13", "F14", "F15", "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24"];
    Some(match code {
        scan::UP => "Up",
        scan::DOWN => "Down",
        scan::RIGHT => "Right",
        scan::LEFT => "Left",
        scan::HOME => "Home",
        scan::END => "End",
        scan::INSERT => "Insert",
        scan::DELETE => "Delete",
        scan::PAGE_UP => "PageUp",
        scan::PAGE_DOWN => "PageDown",
        scan::F1..=scan::F12 => F[usize::from(code - scan::F1)],
        scan::ESC => "Esc",
        scan::PAUSE => "Pause",
        scan::F13..=0x73 => F13[usize::from(code - scan::F13)],
        _ => return None,
    })
}

/// Keys a firmware may use as boot hotkeys (F-keys, Esc, Delete): the
/// driver logs these when it delivers them. Typing is never logged.
pub fn is_hotkey_like(code: u16) -> bool {
    matches!(code, scan::F1..=scan::F12 | scan::ESC | scan::DELETE | scan::F13..=0x73)
}

/// UEFI control characters.
pub mod chars {
    pub const NULL: u16 = 0x00;
    pub const BACKSPACE: u16 = 0x08;
    pub const TAB: u16 = 0x09;
    pub const CARRIAGE_RETURN: u16 = 0x0D;
}

/// HID modifier byte bits.
pub mod modifier {
    pub const LCTRL: u8 = 0x01;
    pub const LSHIFT: u8 = 0x02;
    pub const LALT: u8 = 0x04;
    pub const LGUI: u8 = 0x08;
    pub const RCTRL: u8 = 0x10;
    pub const RSHIFT: u8 = 0x20;
    pub const RALT: u8 = 0x40;
    pub const RGUI: u8 = 0x80;
    pub const SHIFT: u8 = LSHIFT | RSHIFT;
}

pub const REPEAT_DELAY_MS: u64 = 500;
pub const REPEAT_RATE_MS: u64 = 20;

/// A repeat that ran this long and ended only with a report that also
/// pressed another key most likely lost its key's release report.
pub const LOST_RELEASE_HINT_MS: u64 = 1500;

const USAGE_CAPS_LOCK: u16 = 0x39;
const USAGE_SCROLL_LOCK: u16 = 0x47;
const USAGE_NUM_LOCK: u16 = 0x53;
const MAX_HELD: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Toggles {
    pub caps: bool,
    pub num: bool,
    pub scroll: bool,
}

impl Toggles {
    /// LED byte of a HID keyboard output report: Num, Caps, Scroll.
    pub fn led_bits(self) -> u8 {
        u8::from(self.num) | (u8::from(self.caps) << 1) | (u8::from(self.scroll) << 2)
    }

    /// EFI_KEY_TOGGLE_STATE: valid, scroll 0x01, num 0x02, caps 0x04.
    pub fn efi(self) -> u8 {
        0x80 | u8::from(self.scroll) | (u8::from(self.num) << 1) | (u8::from(self.caps) << 2)
    }

    pub fn from_efi(state: u8) -> Self {
        Self { scroll: state & 0x01 != 0, num: state & 0x02 != 0, caps: state & 0x04 != 0 }
    }
}

/// EFI_KEY_SHIFT_STATE for HID modifier bits (valid bit set).
pub fn efi_shift_state(modifiers: u8) -> u32 {
    use modifier::*;
    let mut state = 0x8000_0000u32;
    for (bit, efi) in [
        (RSHIFT, 0x01),
        (LSHIFT, 0x02),
        (RCTRL, 0x04),
        (LCTRL, 0x08),
        (RALT, 0x10),
        (LALT, 0x20),
        (RGUI, 0x40),
        (LGUI, 0x80),
    ] {
        if modifiers & bit != 0 {
            state |= efi;
        }
    }
    state
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub scan: u16,
    pub unicode: u16,
}

impl Key {
    const fn ch(c: char) -> Self {
        Self { scan: scan::NULL, unicode: c as u16 }
    }

    const fn sc(code: u16) -> Self {
        Self { scan: code, unicode: chars::NULL }
    }
}

/// A keyboard layout: what each of the [`LAYOUT_KEYS`] types (the others
/// are the same on all of them). Generated from xkeyboard-config:
/// `crate::layouts`, scripts/xkb-layouts.py.
#[derive(Debug)]
pub struct Layout {
    /// The XKB name: what `bt-kb-dxe.layout` names.
    pub name: &'static str,
    pub title: &'static str,
    /// Per key, at index Shift + 2 AltGr (Right Alt) + 4 Caps Lock: the
    /// character, 0 for none.
    pub keys: [[u16; 8]; LAYOUT_KEYS],
}

/// The keys a layout gives characters to: usages 0x04-0x27 (letters and
/// digits), 0x2D-0x38 (punctuation) and 0x64 (the ISO keyboards' key left
/// of Z).
pub const LAYOUT_KEYS: usize = 49;

fn layout_key(usage: u16) -> Option<usize> {
    match usage {
        0x04..=0x27 => Some(usize::from(usage - 0x04)),
        0x2D..=0x38 => Some(36 + usize::from(usage - 0x2D)),
        0x64 => Some(48),
        _ => None,
    }
}

/// The default: US, by key position, as UEFI firmware reads a wired
/// keyboard.
pub fn us() -> &'static Layout {
    &crate::layouts::LAYOUTS[0]
}

pub fn layout_named(name: &str) -> Option<&'static Layout> {
    crate::layouts::LAYOUTS.iter().find(|l| l.name.eq_ignore_ascii_case(name))
}

const DIGITS: &[u8; 10] = b"1234567890";
const SHIFTED_DIGITS: &[u8; 10] = b"!@#$%^&*()";
// Usages 0x2D..=0x38: - = [ ] \ (non-US #) ; ' ` , . /
const PUNCT: &[u8; 12] = b"-=[]\\#;'`,./";
const SHIFTED_PUNCT: &[u8; 12] = b"_+{}|~:\"~<>?";

/// The UEFI key a usage produces, or `None` for modifiers, lock keys,
/// usages UEFI has no key for, and keys the layout gives no character
/// with these modifiers.
pub fn translate(usage: u16, modifiers: u8, toggles: Toggles, layout: &Layout) -> Option<Key> {
    let shift = modifiers & modifier::SHIFT != 0;
    if let Some(i) = layout_key(usage) {
        let altgr = modifiers & modifier::RALT != 0;
        let c = layout.keys[i][usize::from(shift) | usize::from(altgr) << 1 | usize::from(toggles.caps) << 2];
        return (c != 0).then_some(Key { scan: scan::NULL, unicode: c });
    }
    Some(match usage {
        0x28 | 0x58 => Key { scan: scan::NULL, unicode: chars::CARRIAGE_RETURN },
        0x29 => Key::sc(scan::ESC),
        0x2A => Key { scan: scan::NULL, unicode: chars::BACKSPACE },
        0x2B => Key { scan: scan::NULL, unicode: chars::TAB },
        0x2C => Key::ch(' '),
        0x3A..=0x43 => Key::sc(scan::F1 + (usage - 0x3A)),
        0x44 => Key::sc(scan::F11),
        0x45 => Key::sc(scan::F12),
        0x48 => Key::sc(scan::PAUSE),
        0x49 => Key::sc(scan::INSERT),
        0x4A => Key::sc(scan::HOME),
        0x4B => Key::sc(scan::PAGE_UP),
        0x4C => Key::sc(scan::DELETE),
        0x4D => Key::sc(scan::END),
        0x4E => Key::sc(scan::PAGE_DOWN),
        0x4F => Key::sc(scan::RIGHT),
        0x50 => Key::sc(scan::LEFT),
        0x51 => Key::sc(scan::DOWN),
        0x52 => Key::sc(scan::UP),
        0x54 => Key::ch('/'),
        0x55 => Key::ch('*'),
        0x56 => Key::ch('-'),
        0x57 => Key::ch('+'),
        // Keypad: digits with Num Lock (and no Shift), navigation otherwise.
        0x59..=0x63 => {
            let digits = toggles.num && !shift;
            match (usage, digits) {
                (0x59..=0x61, true) => Key::ch((b'1' + (usage - 0x59) as u8) as char),
                (0x62, true) => Key::ch('0'),
                (0x63, true) => Key::ch('.'),
                (0x59, false) => Key::sc(scan::END),
                (0x5A, false) => Key::sc(scan::DOWN),
                (0x5B, false) => Key::sc(scan::PAGE_DOWN),
                (0x5C, false) => Key::sc(scan::LEFT),
                (0x5E, false) => Key::sc(scan::RIGHT),
                (0x5F, false) => Key::sc(scan::HOME),
                (0x60, false) => Key::sc(scan::UP),
                (0x61, false) => Key::sc(scan::PAGE_UP),
                (0x62, false) => Key::sc(scan::INSERT),
                (0x63, false) => Key::sc(scan::DELETE),
                _ => return None, // keypad 5 without Num Lock
            }
        }
        0x68..=0x73 => Key::sc(scan::F13 + (usage - 0x68)),
        _ => return None,
    })
}

/// The F-row of the Microsoft Ergonomic Keyboard with its Fn lock in media
/// mode (measured on Dec 12): F1–F8 send these consumer usages (Mute,
/// Volume Down and Up, Previous, Play/Pause, Next, Brightness Down and Up).
/// Firmware has no use for media keys, so they type their F-key: a boot
/// hotkey (F2 setup, F11 boot menu) works in either mode.
/// shortcut: one keyboard's F-row, for any keyboard; a keyboard with a
/// volume knob would type F2 and F3 with it.
const MEDIA_F_ROW: [u16; 8] = [0xE2, 0xEA, 0xE9, 0xB6, 0xCD, 0xB5, 0x70, 0x6F];

/// The F-key a media key (consumer usage) of that F-row stands for.
pub fn media_f_key(usage: u16) -> Option<Key> {
    MEDIA_F_ROW.iter().position(|&u| u == usage).map(|i| Key::sc(scan::F1 + i as u16))
}

/// F9–F12 of that F-row in media mode: Windows-key shortcuts, as keyboard
/// reports with exactly these modifiers held.
fn media_f_shortcut(usage: u16, modifiers: u8) -> Option<Key> {
    use modifier::{LGUI, RCTRL, RSHIFT};
    const F21: u16 = 0x70;
    const TAB: u16 = 0x2B;
    Some(Key::sc(match (usage, modifiers) {
        (F21, m) if m == LGUI | RSHIFT => scan::F1 + 8,
        (TAB, LGUI) => scan::F10,
        (F21, m) if m == LGUI | RCTRL => scan::F11,
        (F21, LGUI) => scan::F12,
        _ => return None,
    }))
}

/// Usage and Shift for a printable ASCII character on a US layout; for
/// typing text in tests and the driver's self-test.
pub fn usage_for_ascii(c: char) -> Option<(u16, bool)> {
    let b = u8::try_from(u32::from(c)).ok()?;
    let find = |table: &[u8], base: u16| table.iter().position(|&t| t == b).map(|i| base + i as u16);
    Some(match b {
        b'a'..=b'z' => (0x04 + u16::from(b - b'a'), false),
        b'A'..=b'Z' => (0x04 + u16::from(b - b'A'), true),
        b'\r' | b'\n' => (0x28, false),
        b'\t' => (0x2B, false),
        b' ' => (0x2C, false),
        _ => {
            if let Some(u) = find(DIGITS, 0x1E) {
                (u, false)
            } else if let Some(u) = find(SHIFTED_DIGITS, 0x1E) {
                (u, true)
            } else if let Some(u) = find(&PUNCT[..5], 0x2D).or_else(|| find(&PUNCT[6..], 0x33)) {
                (u, false)
            } else if let Some(u) = find(&SHIFTED_PUNCT[..5], 0x2D).or_else(|| find(&SHIFTED_PUNCT[6..], 0x33)) {
                (u, true)
            } else {
                return None;
            }
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A key press, or a repeat of the last one.
    Key { key: Key, modifiers: u8, toggles: Toggles, repeat: bool },
    /// Only modifiers changed: a UEFI "partial" key (scan and unicode 0).
    Modifiers { modifiers: u8, toggles: Toggles },
    /// A lock key changed the toggles; the LEDs should follow.
    Toggles(Toggles),
}

/// Whether a key repeats while held. Enter, Esc and the function keys
/// (and Pause) don't: holding them is never useful in firmware, and a
/// repeat that runs away because the key's release report was lost (Nov 3,
/// in AMI setup) could confirm a dialog, leave a menu, load the defaults
/// (F9) or save and exit (F10). A lost release can then only move the
/// cursor or type.
pub fn repeats(key: &Key) -> bool {
    key.unicode != chars::CARRIAGE_RETURN
        && !matches!(key.scan, scan::F1..=scan::F12 | scan::ESC | scan::F13..=0x73 | scan::PAUSE)
}

/// The key that repeats.
#[derive(Clone, Copy, Debug)]
struct Repeat {
    usage: u16,
    /// When it next repeats.
    next_ms: u64,
    /// When it was pressed.
    since_ms: u64,
}

#[derive(Debug, Default)]
pub struct KeyboardState {
    held: [u16; MAX_HELD],
    held_len: usize,
    modifiers: u8,
    pub toggles: Toggles,
    /// `None`: US ([`us`]).
    pub layout: Option<&'static Layout>,
    repeat: Option<Repeat>,
    /// Repeats that ran for [`LOST_RELEASE_HINT_MS`] or longer and ended
    /// only with a report that also pressed another key: most likely their
    /// key's release report was lost on the way.
    pub suspect_lost_releases: u32,
}

impl KeyboardState {
    fn is_held(&self, usage: u16) -> bool {
        self.held[..self.held_len].contains(&usage)
    }

    pub fn modifiers(&self) -> u8 {
        self.modifiers
    }

    /// One input report: modifier bits and the usages held down.
    pub fn report(&mut self, modifiers: u8, held: &[u16], now_ms: u64, out: &mut dyn FnMut(Event)) {
        // ErrorRollOver / POSTFail / ErrorUndefined: too many keys; the
        // report says nothing about which. Keep the previous state.
        if held.iter().any(|&u| (0x01..=0x03).contains(&u)) {
            return;
        }
        let modifiers_changed = modifiers != self.modifiers;
        self.modifiers = modifiers;
        let previous_repeat = self.repeat;

        let mut pressed = false;
        for &usage in held.iter().filter(|&&u| u != 0) {
            if self.is_held(usage) {
                continue;
            }
            match usage {
                USAGE_CAPS_LOCK | USAGE_NUM_LOCK | USAGE_SCROLL_LOCK => {
                    match usage {
                        USAGE_CAPS_LOCK => self.toggles.caps = !self.toggles.caps,
                        USAGE_NUM_LOCK => self.toggles.num = !self.toggles.num,
                        _ => self.toggles.scroll = !self.toggles.scroll,
                    }
                    out(Event::Toggles(self.toggles));
                    out(Event::Modifiers { modifiers, toggles: self.toggles });
                    pressed = true;
                }
                _ => {
                    // A media-mode F-key comes without the Windows key and the
                    // rest: a firmware may want its hotkey without modifiers.
                    let (key, modifiers) = match media_f_shortcut(usage, modifiers) {
                        Some(key) => (Some(key), 0),
                        None => (translate(usage, modifiers, self.toggles, self.layout.unwrap_or_else(us)), modifiers),
                    };
                    if let Some(key) = key {
                        out(Event::Key { key, modifiers, toggles: self.toggles, repeat: false });
                        // The last key pressed repeats, if it may.
                        self.repeat =
                            repeats(&key).then_some(Repeat { usage, next_ms: now_ms + REPEAT_DELAY_MS, since_ms: now_ms });
                        pressed = true;
                    }
                }
            }
        }

        self.held_len = 0;
        for &usage in held.iter().filter(|&&u| u != 0) {
            if self.held_len < MAX_HELD && !self.is_held(usage) {
                self.held[self.held_len] = usage;
                self.held_len += 1;
            }
        }
        if let Some(r) = self.repeat {
            if !self.is_held(r.usage) {
                self.repeat = None;
            }
        }
        if let Some(r) = previous_repeat {
            if pressed && !self.is_held(r.usage) && now_ms.saturating_sub(r.since_ms) >= LOST_RELEASE_HINT_MS {
                self.suspect_lost_releases += 1;
            }
        }
        if modifiers_changed && !pressed {
            out(Event::Modifiers { modifiers, toggles: self.toggles });
        }
    }

    /// Key repeat; call regularly.
    pub fn tick(&mut self, now_ms: u64, out: &mut dyn FnMut(Event)) {
        let Some(r) = self.repeat else { return };
        if now_ms < r.next_ms {
            return;
        }
        match translate(r.usage, self.modifiers, self.toggles, self.layout.unwrap_or_else(us)) {
            Some(key) => {
                out(Event::Key { key, modifiers: self.modifiers, toggles: self.toggles, repeat: true });
                self.repeat = Some(Repeat { next_ms: now_ms + REPEAT_RATE_MS, ..r });
            }
            None => self.repeat = None,
        }
    }

    /// The keyboard went away: nothing is held any more.
    pub fn release_all(&mut self) {
        self.held_len = 0;
        self.modifiers = 0;
        self.repeat = None;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    fn run(state: &mut KeyboardState, modifiers: u8, held: &[u16], now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        state.report(modifiers, held, now, &mut |e| events.push(e));
        events
    }

    fn keys(events: &[Event]) -> std::string::String {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Key { key, .. } if key.unicode != 0 => char::from_u32(u32::from(key.unicode)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn key_names() {
        assert_eq!(scan_name(0x0C), Some("F2"));
        assert_eq!(scan_name(scan::F12), Some("F12"));
        assert_eq!(scan_name(scan::ESC), Some("Esc"));
        assert_eq!(scan_name(0x69), Some("F14"));
        assert_eq!(scan_name(0x74), None);
        assert!(is_hotkey_like(0x0C) && is_hotkey_like(scan::DELETE) && is_hotkey_like(scan::ESC));
        assert!(!is_hotkey_like(scan::UP) && !is_hotkey_like(scan::NULL));
    }

    #[test]
    fn the_us_layout_is_the_hand_written_one() {
        // What bt-kb-dxe always typed (and the tables usage_for_ascii goes
        // by), so the generated default changes nothing. Also a check on
        // scripts/xkb-layouts.py's usage-to-key table.
        let us = us();
        assert_eq!(us.name, "us");
        let expect = |usage: u16, plain: u8, shifted: u8, caps_inverts: bool| {
            let (p, s) = (u16::from(plain), u16::from(shifted));
            let with_caps = if caps_inverts { [s, p] } else { [p, s] };
            let want = [p, s, p, s, with_caps[0], with_caps[1], with_caps[0], with_caps[1]];
            assert_eq!(us.keys[layout_key(usage).unwrap()], want, "usage {usage:#04x}");
        };
        for i in 0..26u8 {
            expect(0x04 + u16::from(i), b'a' + i, b'A' + i, true);
        }
        for i in 0..10 {
            expect(0x1E + i as u16, DIGITS[i], SHIFTED_DIGITS[i], false);
        }
        for i in 0..12 {
            expect(0x2D + i as u16, PUNCT[i], SHIFTED_PUNCT[i], false);
        }
        expect(0x64, b'\\', b'|', false);
    }

    #[test]
    fn layouts_type_what_their_keys_say() {
        let key = |layout: &str, usage: u16, modifiers: u8, caps: bool| {
            let toggles = Toggles { caps, ..Toggles::default() };
            translate(usage, modifiers, toggles, layout_named(layout).unwrap()).map(|k| char::from_u32(k.unicode.into()).unwrap())
        };
        // German: QWERTZ, @ on AltGr+Q, ß next to 0.
        assert_eq!((key("de", 0x1C, 0, false), key("de", 0x1D, 0, false)), (Some('z'), Some('y')));
        assert_eq!(key("de", 0x14, modifier::RALT, false), Some('@'));
        assert_eq!(key("de", 0x2D, 0, false), Some('ß'));
        // Hungarian: QWERTZ, 0 left of 1, @ on AltGr+V, ' on Shift+1.
        assert_eq!((key("hu", 0x1C, 0, false), key("hu", 0x35, 0, false)), (Some('z'), Some('0')));
        assert_eq!((key("hu", 0x19, modifier::RALT, false), key("hu", 0x1E, modifier::LSHIFT, false)), (Some('@'), Some('\'')));
        assert_eq!((key("hu", 0x33, 0, false), key("hu", 0x33, 0, true)), (Some('é'), Some('É')));
        // French: AZERTY, the digits on Shift.
        assert_eq!((key("fr", 0x04, 0, false), key("fr", 0x14, 0, false)), (Some('q'), Some('a')));
        assert_eq!((key("fr", 0x1E, 0, false), key("fr", 0x1E, modifier::RSHIFT, false)), (Some('&'), Some('1')));
        // UK: " on Shift+2, the ISO keys.
        assert_eq!((key("gb", 0x1F, modifier::LSHIFT, false), key("gb", 0x32, 0, false)), (Some('"'), Some('#')));
        // Right Alt does nothing to a US key.
        assert_eq!(key("us", 0x19, modifier::RALT, false), Some('v'));
    }

    #[test]
    fn layouts_by_name() {
        let names: Vec<&str> = crate::layouts::LAYOUTS.iter().map(|l| l.name).collect();
        assert_eq!(names[0], "us");
        assert!(names.iter().enumerate().all(|(i, n)| !names[..i].contains(n)), "{names:?}");
        assert_eq!(layout_named("HU").map(|l| l.title), Some("Hungarian"));
        assert!(layout_named("xx").is_none());
        // The keyboard state types with the one it is given.
        let mut s = KeyboardState { layout: layout_named("hu"), ..KeyboardState::default() };
        assert_eq!(keys(&run(&mut s, 0, &[0x1C], 0)), "z");
    }

    #[test]
    fn letters_shift_and_caps_lock() {
        let off = Toggles::default();
        let caps = Toggles { caps: true, ..off };
        assert_eq!(translate(0x04, 0, off, us()), Some(Key::ch('a')));
        assert_eq!(translate(0x04, modifier::LSHIFT, off, us()), Some(Key::ch('A')));
        assert_eq!(translate(0x1D, 0, caps, us()), Some(Key::ch('Z')));
        assert_eq!(translate(0x1D, modifier::RSHIFT, caps, us()), Some(Key::ch('z')));
        // Caps Lock leaves digits alone.
        assert_eq!(translate(0x1E, 0, caps, us()), Some(Key::ch('1')));
        assert_eq!(translate(0x1E, modifier::LSHIFT, off, us()), Some(Key::ch('!')));
    }

    #[test]
    fn media_mode_f_row() {
        assert_eq!(media_f_key(0xE2), Some(Key::sc(scan::F1)));
        assert_eq!(media_f_key(0xEA), Some(Key::sc(scan::F1 + 1)));
        assert_eq!(media_f_key(0x6F), Some(Key::sc(scan::F1 + 7)));
        assert_eq!(media_f_key(0x00), None);
        // F9–F12, as the keyboard sends them: F-keys without modifiers.
        let mut s = KeyboardState::default();
        for (modifiers, usage, f) in [(0x28, 0x70, scan::F1 + 8), (0x08, 0x2B, scan::F10), (0x18, 0x70, scan::F11), (0x08, 0x70, scan::F12)] {
            let events = run(&mut s, modifiers, &[usage], 0);
            assert!(matches!(events[..], [Event::Key { key, modifiers: 0, .. }] if key == Key::sc(f)), "{events:?}");
            run(&mut s, 0, &[], 10);
        }
        // F21 with other modifiers stays F21; Tab without the Windows key stays Tab.
        assert!(matches!(run(&mut s, 0x01, &[0x70], 20)[..], [Event::Key { key, modifiers: 0x01, .. }] if key == Key::sc(0x70)));
        run(&mut s, 0, &[], 30);
        assert_eq!(keys(&run(&mut s, 0, &[0x2B], 40)), "\t");
    }

    #[test]
    fn special_keys() {
        let off = Toggles::default();
        assert_eq!(translate(0x28, 0, off, us()), Some(Key { scan: 0, unicode: 0x0D }));
        assert_eq!(translate(0x2A, 0, off, us()), Some(Key { scan: 0, unicode: 0x08 }));
        assert_eq!(translate(0x29, 0, off, us()), Some(Key::sc(scan::ESC)));
        assert_eq!(translate(0x3A, 0, off, us()), Some(Key::sc(scan::F1)));
        assert_eq!(translate(0x43, 0, off, us()), Some(Key::sc(scan::F10)));
        assert_eq!(translate(0x44, 0, off, us()), Some(Key::sc(scan::F11)));
        assert_eq!(translate(0x45, 0, off, us()), Some(Key::sc(scan::F12)));
        assert_eq!(translate(0x52, 0, off, us()), Some(Key::sc(scan::UP)));
        assert_eq!(translate(0x4C, 0, off, us()), Some(Key::sc(scan::DELETE)));
        assert_eq!(translate(0x2F, modifier::LSHIFT, off, us()), Some(Key::ch('{')));
        assert_eq!(translate(0x38, modifier::LSHIFT, off, us()), Some(Key::ch('?')));
        assert_eq!(translate(0xE1, 0, off, us()), None);
        assert_eq!(translate(0x39, 0, off, us()), None);
    }

    #[test]
    fn keypad_follows_num_lock() {
        let num = Toggles { num: true, ..Toggles::default() };
        assert_eq!(translate(0x59, 0, num, us()), Some(Key::ch('1')));
        assert_eq!(translate(0x62, 0, num, us()), Some(Key::ch('0')));
        assert_eq!(translate(0x59, 0, Toggles::default(), us()), Some(Key::sc(scan::END)));
        assert_eq!(translate(0x60, modifier::LSHIFT, num, us()), Some(Key::sc(scan::UP)));
        assert_eq!(translate(0x5D, 0, Toggles::default(), us()), None);
    }

    #[test]
    fn only_new_keys_count() {
        let mut s = KeyboardState::default();
        assert_eq!(keys(&run(&mut s, 0, &[0x04], 0)), "a");
        assert_eq!(keys(&run(&mut s, 0, &[0x04, 0x16], 10)), "s");
        assert_eq!(run(&mut s, 0, &[0x16], 20), std::vec![]);
        assert_eq!(run(&mut s, 0, &[], 30), std::vec![]);
    }

    #[test]
    fn repeat_after_delay_then_at_rate() {
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x51], 1000); // Down
        let mut out = Vec::new();
        for t in (1000..=1600).step_by(10) {
            s.tick(t, &mut |e| out.push((t, e)));
        }
        let times: Vec<u64> = out.iter().map(|(t, _)| *t).collect();
        assert_eq!(times, std::vec![1500, 1520, 1540, 1560, 1580, 1600]);
        assert!(out.iter().all(|(_, e)| matches!(e, Event::Key { key, repeat: true, .. } if key.scan == scan::DOWN)));

        // Releasing the key stops the repeat.
        run(&mut s, 0, &[], 1605);
        let mut more = Vec::new();
        s.tick(3000, &mut |e| more.push(e));
        assert!(more.is_empty());
    }

    #[test]
    fn enter_esc_and_function_keys_dont_repeat() {
        // Enter, keypad Enter, Esc, F9, F10, Pause.
        for usage in [0x28u16, 0x58, 0x29, 0x42, 0x43, 0x48] {
            let mut s = KeyboardState::default();
            assert_eq!(run(&mut s, 0, &[usage], 0).len(), 1, "usage {usage:#x} gave no key");
            let mut out = Vec::new();
            for t in (0..=2000).step_by(10) {
                s.tick(t, &mut |e| out.push(e));
            }
            assert!(out.is_empty(), "usage {usage:#x} repeated");
        }
        // Delete, Backspace, Up and a letter still do.
        for usage in [0x4Cu16, 0x2A, 0x52, 0x04] {
            let mut s = KeyboardState::default();
            run(&mut s, 0, &[usage], 0);
            let mut out = Vec::new();
            s.tick(600, &mut |e| out.push(e));
            assert_eq!(out.len(), 1, "usage {usage:#x} didn't repeat");
        }
    }

    #[test]
    fn pressing_a_key_that_doesnt_repeat_stops_the_repeat() {
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x51], 0); // Down, held
        run(&mut s, 0, &[0x51, 0x28], 700); // and Enter
        let mut out = Vec::new();
        for t in (700..=2000).step_by(10) {
            s.tick(t, &mut |e| out.push(e));
        }
        assert!(out.is_empty());
    }

    #[test]
    fn a_long_repeat_ended_by_another_key_is_counted() {
        // Down's release report is lost: the next report has Enter alone.
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x51], 0);
        run(&mut s, 0, &[0x28], 3000);
        assert_eq!(s.suspect_lost_releases, 1);
        // Not counted: an ordinary release, quick changes from one key to
        // another, and a long hold of a key that doesn't repeat.
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x51], 0);
        run(&mut s, 0, &[], 3000);
        run(&mut s, 0, &[0x52], 3100);
        run(&mut s, 0, &[0x51], 3300);
        run(&mut s, 0, &[0x28], 3400);
        run(&mut s, 0, &[0x51], 8000);
        assert_eq!(s.suspect_lost_releases, 0);
    }

    #[test]
    fn the_last_key_pressed_repeats_and_stops_on_its_release() {
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x04], 0);
        run(&mut s, 0, &[0x04, 0x05], 100);
        let mut out = Vec::new();
        s.tick(700, &mut |e| out.push(e));
        assert_eq!(keys(&out), "b");
        // Releasing b while a is still held stops the repeat (as UsbKbDxe does).
        run(&mut s, 0, &[0x04], 710);
        out.clear();
        s.tick(2000, &mut |e| out.push(e));
        assert!(out.is_empty());
    }

    #[test]
    fn modifier_only_changes_are_partial_keys() {
        let mut s = KeyboardState::default();
        let ev = run(&mut s, modifier::LSHIFT, &[], 0);
        assert_eq!(ev, std::vec![Event::Modifiers { modifiers: modifier::LSHIFT, toggles: Toggles::default() }]);
        // A key together with the modifier change gives just the key.
        let ev = run(&mut s, modifier::LSHIFT | modifier::LCTRL, &[0x04], 10);
        assert_eq!(keys(&ev), "A");
        assert_eq!(ev.len(), 1);
    }

    #[test]
    fn caps_lock_toggles_and_reports_leds() {
        let mut s = KeyboardState::default();
        let ev = run(&mut s, 0, &[0x39], 0);
        let caps = Toggles { caps: true, ..Toggles::default() };
        assert_eq!(ev[0], Event::Toggles(caps));
        assert_eq!(caps.led_bits(), 0x02);
        assert_eq!(caps.efi(), 0x84);
        run(&mut s, 0, &[], 50);
        assert_eq!(keys(&run(&mut s, 0, &[0x04], 100)), "A");
        // Holding Caps Lock does not toggle again; a second press does.
        run(&mut s, 0, &[], 150);
        run(&mut s, 0, &[0x39], 200);
        assert!(!s.toggles.caps);
    }

    #[test]
    fn rollover_errors_keep_state() {
        let mut s = KeyboardState::default();
        run(&mut s, 0, &[0x04], 0);
        assert_eq!(run(&mut s, 0, &[0x01; 6], 10), std::vec![]);
        // Still holding a: no new press when it is reported again.
        assert_eq!(run(&mut s, 0, &[0x04], 20), std::vec![]);
    }

    #[test]
    fn release_all_stops_repeat() {
        let mut s = KeyboardState::default();
        run(&mut s, modifier::LSHIFT, &[0x04], 0);
        s.release_all();
        let mut out = Vec::new();
        s.tick(5000, &mut |e| out.push(e));
        assert!(out.is_empty());
        assert_eq!(s.modifiers(), 0);
    }

    #[test]
    fn efi_shift_state_bits() {
        assert_eq!(efi_shift_state(0), 0x8000_0000);
        assert_eq!(efi_shift_state(modifier::LSHIFT | modifier::RCTRL), 0x8000_0006);
        assert_eq!(efi_shift_state(modifier::LGUI | modifier::RALT), 0x8000_0090);
        assert_eq!(Toggles::from_efi(0x86), Toggles { caps: true, num: true, scroll: false });
    }

    #[test]
    fn ascii_round_trips_through_usages() {
        for c in (0x20u8..0x7F).map(char::from) {
            let (usage, shift) = usage_for_ascii(c).unwrap_or_else(|| panic!("no usage for {c:?}"));
            let modifiers = if shift { modifier::LSHIFT } else { 0 };
            let key = translate(usage, modifiers, Toggles::default(), us()).unwrap();
            assert_eq!(key.unicode, c as u16, "{c:?} -> usage {usage:#04x}");
        }
        assert_eq!(usage_for_ascii('\n'), Some((0x28, false)));
    }
}
