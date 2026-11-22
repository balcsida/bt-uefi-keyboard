//! Just enough of a HID report descriptor parser to find a keyboard's input
//! report (where the modifier byte is and where the pressed keys are: an
//! array of usages, or a bitmap with one bit per key) and a mouse's
//! (buttons, relative X and Y, wheel).
//!
//! In HID over GATT (report protocol), each Report characteristic carries
//! one report without its report ID byte, so offsets here exclude it.

use alloc::vec::Vec;

const PAGE_GENERIC_DESKTOP: u16 = 0x01;
const PAGE_KEYBOARD: u16 = 0x07;
const PAGE_BUTTON: u16 = 0x09;
const MAX_REPORT_IDS: usize = 16;

/// Where the pressed keys are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyField {
    /// `count` slots of `size` bits, each holding the usage of a pressed key.
    Array { bit: usize, count: usize, size: usize },
    /// One bit per key, for usages `first_usage..first_usage + count`.
    Bitmap { bit: usize, first_usage: u16, count: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyboardReport {
    /// `None` if the descriptor uses no report IDs.
    pub report_id: Option<u8>,
    /// Bit offset of the eight modifier bits (LCtrl first), if present.
    pub modifiers_bit: Option<usize>,
    pub keys: KeyField,
    /// Size of the whole input report in bits.
    pub bits: usize,
}

#[derive(Default, Clone, Copy)]
struct Globals {
    usage_page: u16,
    report_size: usize,
    report_count: usize,
    report_id: Option<u8>,
}

#[derive(Default)]
struct Locals {
    usages: Vec<u32>,
    usage_min: Option<u32>,
    usage_max: Option<u32>,
}

impl Locals {
    /// First usage of the item and its page (a 4-byte usage carries its own page).
    fn first(&self, page: u16) -> Option<(u16, u16)> {
        let usage = self.usage_min.or_else(|| self.usages.first().copied())?;
        let page = if usage > 0xFFFF { (usage >> 16) as u16 } else { page };
        Some((page, usage as u16))
    }
}

/// Bit position of the next input field, per report ID.
struct Positions(Vec<(Option<u8>, usize)>);

impl Positions {
    fn get(&mut self, id: Option<u8>) -> &mut usize {
        let index = match self.0.iter().position(|(i, _)| *i == id) {
            Some(index) => index,
            None => {
                self.0.push((id, 0));
                self.0.len() - 1
            }
        };
        &mut self.0[index].1
    }
}

/// One Input main item, as the walk meets it.
struct Input<'a> {
    id: Option<u8>,
    /// Where it starts in its report.
    bit: usize,
    size: usize,
    count: usize,
    page: u16,
    locals: &'a Locals,
    flags: u32,
}

impl Input<'_> {
    fn constant(&self) -> bool {
        self.flags & 0x01 != 0
    }
    fn variable(&self) -> bool {
        self.flags & 0x02 != 0
    }
    fn relative(&self) -> bool {
        self.flags & 0x04 != 0
    }
    /// Field `k`'s usage and its page: from a range, or from the list,
    /// whose last usage stands for the fields beyond it.
    fn usage(&self, k: usize) -> Option<(u16, u16)> {
        let usage = match self.locals.usage_min {
            Some(min) => min + k as u32,
            None => *self.locals.usages.get(k).or(self.locals.usages.last())?,
        };
        let page = if usage > 0xFFFF { (usage >> 16) as u16 } else { self.page };
        Some((page, usage as u16))
    }
}

/// Walk `descriptor`, giving `f` every Input item. The result is each
/// report's size in bits, by report ID; `None` if the descriptor is cut
/// short or has more report IDs than this keeps track of.
fn walk(descriptor: &[u8], mut f: impl FnMut(&Input)) -> Option<Vec<(Option<u8>, usize)>> {
    let mut globals = Globals::default();
    let mut stack: Vec<Globals> = Vec::new();
    let mut locals = Locals::default();
    let mut positions = Positions(Vec::new());

    let mut i = 0;
    while i < descriptor.len() {
        let prefix = descriptor[i];
        if prefix == 0xFE {
            // Long item: [0xFE][size][tag][data...]
            let size = usize::from(*descriptor.get(i + 1)?);
            i += 3 + size;
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => usize::from(n),
        };
        let data = descriptor.get(i + 1..i + 1 + size)?;
        let value = data.iter().rev().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        i += 1 + size;

        match (prefix >> 2) & 0x03 {
            // Main items.
            0 => {
                if prefix >> 4 == 0x8 {
                    let id = globals.report_id;
                    let bit = *positions.get(id);
                    f(&Input {
                        id,
                        bit,
                        size: globals.report_size,
                        count: globals.report_count,
                        page: globals.usage_page,
                        locals: &locals,
                        flags: value,
                    });
                    *positions.get(id) = bit + globals.report_size * globals.report_count;
                }
                locals = Locals::default();
            }
            // Global items.
            1 => match prefix >> 4 {
                0x0 => globals.usage_page = value as u16,
                0x7 => globals.report_size = value as usize,
                0x8 => globals.report_id = Some(value as u8),
                0x9 => globals.report_count = value as usize,
                0xA => stack.push(globals),
                0xB => globals = stack.pop().unwrap_or_default(),
                _ => {}
            },
            // Local items.
            2 => match prefix >> 4 {
                0x0 => locals.usages.push(value),
                0x1 => locals.usage_min = Some(value),
                0x2 => locals.usage_max = Some(value),
                _ => {}
            },
            _ => {}
        }
        if positions.0.len() > MAX_REPORT_IDS {
            return None;
        }
    }
    Some(positions.0)
}

/// Parse `descriptor` and return the first input report with keyboard keys.
pub fn find_keyboard_report(descriptor: &[u8]) -> Option<KeyboardReport> {
    let mut found: Vec<KeyboardReport> = Vec::new();
    let mut modifiers: Vec<(Option<u8>, usize)> = Vec::new();
    let sizes = walk(descriptor, |input| {
        let Some((PAGE_KEYBOARD, usage)) = input.locals.first(input.page).filter(|_| !input.constant()) else { return };
        let (id, bit) = (input.id, input.bit);
        if input.variable() && usage == 0xE0 && input.size == 1 {
            modifiers.push((id, bit));
        } else if input.variable() && input.size == 1 {
            let keys = KeyField::Bitmap { bit, first_usage: usage, count: input.count };
            found.push(KeyboardReport { report_id: id, modifiers_bit: None, keys, bits: 0 });
        } else if !input.variable() {
            let keys = KeyField::Array { bit, count: input.count, size: input.size };
            found.push(KeyboardReport { report_id: id, modifiers_bit: None, keys, bits: 0 });
        }
    })?;
    let mut report = *found.first()?;
    report.modifiers_bit = modifiers.iter().find(|(id, _)| *id == report.report_id).map(|(_, bit)| *bit);
    report.bits = sizes.iter().find(|(id, _)| *id == report.report_id).map(|(_, bits)| *bits).unwrap_or(0);
    Some(report)
}

/// Where a value is in a report: its first bit, and how many bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub bit: usize,
    pub size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseReport {
    /// `None` if the descriptor uses no report IDs.
    pub report_id: Option<u8>,
    /// The first button's bit (button 1, the left one) and how many
    /// buttons, one bit each.
    pub buttons: Option<(usize, usize)>,
    /// Relative movement, signed.
    pub x: Field,
    pub y: Field,
    pub wheel: Option<Field>,
}

/// What one mouse report says.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pointing {
    /// Bit n: button n + 1 is held.
    pub buttons: u32,
    pub dx: i32,
    pub dy: i32,
    pub wheel: i32,
}

/// Parse `descriptor` and return the first input report with relative X
/// and Y: a mouse's (absolute ones are a tablet's or a touch screen's).
pub fn find_mouse_report(descriptor: &[u8]) -> Option<MouseReport> {
    #[derive(Clone, Copy)]
    struct Partial {
        id: Option<u8>,
        buttons: Option<(usize, usize)>,
        x: Option<Field>,
        y: Option<Field>,
        wheel: Option<Field>,
    }
    let mut partial: Vec<Partial> = Vec::new();
    walk(descriptor, |input| {
        if input.constant() || !input.variable() {
            return;
        }
        let index = partial.iter().position(|p| p.id == input.id).unwrap_or_else(|| {
            partial.push(Partial { id: input.id, buttons: None, x: None, y: None, wheel: None });
            partial.len() - 1
        });
        let p = &mut partial[index];
        for k in 0..input.count {
            let Some((page, usage)) = input.usage(k) else { break };
            let field = Some(Field { bit: input.bit + k * input.size, size: input.size });
            match (page, usage) {
                (PAGE_BUTTON, _) if input.size == 1 => {
                    p.buttons = p.buttons.or(Some((input.bit, input.count)));
                    break;
                }
                (PAGE_GENERIC_DESKTOP, 0x30) if input.relative() => p.x = p.x.or(field),
                (PAGE_GENERIC_DESKTOP, 0x31) if input.relative() => p.y = p.y.or(field),
                (PAGE_GENERIC_DESKTOP, 0x38) if input.relative() => p.wheel = p.wheel.or(field),
                _ => {}
            }
        }
    })?;
    let p = partial.iter().find(|p| p.x.is_some() && p.y.is_some())?;
    Some(MouseReport { report_id: p.id, buttons: p.buttons, x: p.x?, y: p.y?, wheel: p.wheel })
}

impl MouseReport {
    pub fn decode(&self, report: &[u8]) -> Option<Pointing> {
        let signed = |f: Field| -> Option<i32> {
            let shift = 32 - f.size.clamp(1, 32);
            Some(((bits_at(report, f.bit, f.size)? << shift) as i32) >> shift)
        };
        Some(Pointing {
            buttons: match self.buttons {
                Some((bit, count)) => bits_at(report, bit, count.min(32))?,
                None => 0,
            },
            dx: signed(self.x)?,
            dy: signed(self.y)?,
            wheel: match self.wheel {
                Some(f) => signed(f)?,
                None => 0,
            },
        })
    }
}

fn bits_at(data: &[u8], bit: usize, size: usize) -> Option<u32> {
    let mut value = 0u32;
    for k in 0..size.min(32) {
        let b = bit + k;
        let byte = *data.get(b / 8)?;
        if byte & (1 << (b % 8)) != 0 {
            value |= 1 << k;
        }
    }
    Some(value)
}

impl KeyboardReport {
    /// Modifier bits and the usages of the pressed keys in one report.
    pub fn decode(&self, report: &[u8]) -> Option<(u8, Vec<u16>)> {
        let modifiers = match self.modifiers_bit {
            Some(bit) => bits_at(report, bit, 8)? as u8,
            None => 0,
        };
        let mut keys = Vec::new();
        match self.keys {
            KeyField::Array { bit, count, size } => {
                for slot in 0..count {
                    let usage = bits_at(report, bit + slot * size, size)? as u16;
                    if usage != 0 {
                        keys.push(usage);
                    }
                }
            }
            KeyField::Bitmap { bit, first_usage, count } => {
                for k in 0..count {
                    if bits_at(report, bit + k, 1)? != 0 {
                        keys.push(first_usage + k as u16);
                    }
                }
            }
        }
        Some((modifiers, keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HID spec's boot-compatible keyboard, with report ID 1.
    const BOOT_LIKE: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, // Generic Desktop, Keyboard, Collection, ID 1
        0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, // modifiers
        0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // 8 x 1 bit, Data Var
        0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // reserved byte, Constant
        0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, // LED output
        0x95, 0x01, 0x75, 0x03, 0x91, 0x01, // LED padding
        0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, // 6 keys
        0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, // Data Array
        0xC0,
    ];

    #[test]
    fn boot_like_keyboard() {
        let report = find_keyboard_report(BOOT_LIKE).unwrap();
        assert_eq!(report.report_id, Some(1));
        assert_eq!(report.modifiers_bit, Some(0));
        assert_eq!(report.keys, KeyField::Array { bit: 16, count: 6, size: 8 });
        assert_eq!(report.bits, 64);
        let (mods, keys) = report.decode(&[0x02, 0x00, 0x04, 0x05, 0, 0, 0, 0]).unwrap();
        assert_eq!(mods, 0x02);
        assert_eq!(keys, std::vec![0x04, 0x05]);
    }

    extern crate std;

    #[test]
    fn eleven_byte_report_without_reserved_byte() {
        // A mouse report first (ID 2) must not shift the keyboard's offsets.
        let descriptor = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x75, 0x01, 0x95, 0x03,
            0x81, 0x02, 0x75, 0x05, 0x95, 0x01, 0x81, 0x01, 0xC0, // mouse buttons, ID 2
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x75, 0x01, 0x95, 0x08,
            0x81, 0x02, // modifiers
            0x75, 0x08, 0x95, 0x0A, 0x19, 0x00, 0x2A, 0xFF, 0x00, 0x81, 0x00, // 10 keys, usage max as 2 bytes
            0xC0,
        ];
        let report = find_keyboard_report(&descriptor).unwrap();
        assert_eq!(report.report_id, Some(1));
        assert_eq!(report.modifiers_bit, Some(0));
        assert_eq!(report.keys, KeyField::Array { bit: 8, count: 10, size: 8 });
        assert_eq!(report.bits, 88);
        let (mods, keys) = report.decode(&[0x00, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!((mods, keys), (0, std::vec![0x06]));
    }

    #[test]
    fn bitmap_keys() {
        let descriptor = [
            0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // modifiers
            0x19, 0x00, 0x29, 0x67, 0x75, 0x01, 0x95, 0x68, 0x81, 0x02, // 104-key bitmap
        ];
        let report = find_keyboard_report(&descriptor).unwrap();
        assert_eq!(report.report_id, None);
        assert_eq!(report.keys, KeyField::Bitmap { bit: 8, first_usage: 0, count: 0x68 });
        // Usage 0x04 ('a') is bit 4 of the bitmap: byte 1, bit 4.
        let mut data = [0u8; 14];
        data[0] = 0x20; // RShift
        data[1] = 0x10;
        let (mods, keys) = report.decode(&data).unwrap();
        assert_eq!((mods, keys), (0x20, std::vec![0x04]));
    }

    /// bt-emu's mouse: ID 1, 5 buttons, X and Y as 16 bits, an 8-bit wheel.
    const EMU_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00,
        0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
        0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, 0x75, 0x10, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08,
        0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
    ];

    #[test]
    fn a_mouse_report() {
        let m = find_mouse_report(EMU_MOUSE).unwrap();
        assert_eq!(m.report_id, Some(1));
        assert_eq!(m.buttons, Some((0, 5)));
        assert_eq!((m.x, m.y, m.wheel), (Field { bit: 8, size: 16 }, Field { bit: 24, size: 16 }, Some(Field { bit: 40, size: 8 })));
        // Left button, 10 right, 5 up, the wheel one notch towards the user.
        assert_eq!(m.decode(&[0x01, 0x0A, 0x00, 0xFB, 0xFF, 0xFF]), Some(Pointing { buttons: 1, dx: 10, dy: -5, wheel: -1 }));
        assert_eq!(m.decode(&[0x01, 0x0A, 0x00]), None);
        // No mouse in a keyboard's descriptor, nor in buttons without X and Y.
        assert_eq!(find_mouse_report(BOOT_LIKE), None);
        let buttons_only = [0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02];
        assert_eq!(find_mouse_report(&buttons_only), None);
    }

    #[test]
    fn a_mouse_with_twelve_bit_movement_after_a_keyboard() {
        // As Logitech's tend to be: a keyboard collection first (ID 1),
        // then the mouse (ID 2) with 16 buttons, X and Y in 12 bits each,
        // a wheel, and AC Pan on the consumer page (not used).
        let descriptor = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
            0x75, 0x08, 0x95, 0x06, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0, // keyboard, ID 1
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x95, 0x10,
            0x75, 0x01, 0x81, 0x02, // 16 buttons
            0x05, 0x01, 0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07, 0x75, 0x0C, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06, // X, Y
            0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81, 0x06, // wheel
            0x05, 0x0C, 0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, // AC Pan
            0xC0, 0xC0,
        ];
        let m = find_mouse_report(&descriptor).unwrap();
        assert_eq!((m.report_id, m.buttons), (Some(2), Some((0, 16))));
        assert_eq!((m.x, m.y, m.wheel), (Field { bit: 16, size: 12 }, Field { bit: 28, size: 12 }, Some(Field { bit: 40, size: 8 })));
        // Right button; x -1, y +2 (0xFFF | 0x002 << 12); wheel +1.
        assert_eq!(m.decode(&[0x02, 0x00, 0xFF, 0x2F, 0x00, 0x01, 0x00]), Some(Pointing { buttons: 2, dx: -1, dy: 2, wheel: 1 }));
        // The keyboard is still found in it, unshifted by the mouse.
        assert_eq!(find_keyboard_report(&descriptor).map(|k| (k.report_id, k.keys)), Some((Some(1), KeyField::Array { bit: 8, count: 6, size: 8 })));
    }

    #[test]
    fn truncated_descriptors_and_reports_fail_softly() {
        assert_eq!(find_keyboard_report(&BOOT_LIKE[..10]), None);
        assert_eq!(find_keyboard_report(&[0x05]), None);
        let report = find_keyboard_report(BOOT_LIKE).unwrap();
        assert_eq!(report.decode(&[0x02, 0x00, 0x04]), None);
    }
}
