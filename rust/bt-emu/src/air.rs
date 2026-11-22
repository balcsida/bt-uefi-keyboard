//! Several devices in range of one controller: a radio model each
//! ([`Radio`], with a link handle of its own), behind what the host sees
//! as one controller.
//!
//! - Commands that carry a connection handle go to the device that has it;
//!   all others go to every device, so each knows the masks, the accept
//!   list and what the host is scanning or connecting to. Of the answers
//!   (Command Complete, Command Status, a failed connection) only the first
//!   device's reach the host: one controller answers once.
//! - One LE Create Connection makes one connection: when a device
//!   connects, the others stop initiating.

use crate::radio::Radio;

pub struct Air {
    pub devices: Vec<Radio>,
    /// The device a script's steps act on.
    pub selected: usize,
}

/// Commands whose first parameter is a connection handle.
const PER_LINK: &[u16] = &[
    0x0406, 0x041D, 0x0C2D, 0x0C7B, 0x0C7C, 0x1405, 0x2013, 0x2015, 0x2016, 0x2019, 0x201A, 0x201B, 0x2020, 0x2021, 0x2022, 0x2030,
    0x2032,
];

fn connection_complete(e: &[u8]) -> Option<u8> {
    match *e {
        [0x3E, _, 0x01 | 0x0A, status, ..] => Some(status),
        _ => None,
    }
}

/// What only the first device's copy of may reach the host.
fn answer(e: &[u8]) -> bool {
    matches!(e.first(), Some(0x0E | 0x0F)) || connection_complete(e).is_some_and(|s| s != 0)
}

impl Air {
    pub fn new(devices: Vec<Radio>) -> Self {
        assert!(!devices.is_empty());
        Self { devices, selected: 0 }
    }

    pub fn sel(&mut self) -> &mut Radio {
        &mut self.devices[self.selected]
    }

    fn owner(&self, handle: u16) -> Option<usize> {
        self.devices.iter().position(|d| d.cfg.handle == handle & 0x0FFF)
    }

    pub fn command(&mut self, cmd: &[u8]) {
        if let [lo, hi, _, h0, h1, ..] = *cmd {
            if PER_LINK.contains(&u16::from_le_bytes([lo, hi])) {
                // A handle nobody has: the first device says so.
                let i = self.owner(u16::from_le_bytes([h0, h1])).unwrap_or(0);
                return self.devices[i].command(cmd);
            }
        }
        for (i, d) in self.devices.iter_mut().enumerate() {
            let before = d.events.len();
            d.command(cmd);
            if i > 0 {
                let mut n = 0;
                d.events.retain(|e| {
                    n += 1;
                    n <= before || !answer(e)
                });
            }
        }
    }

    pub fn acl_from_host(&mut self, packet: &[u8]) {
        let i = packet.first_chunk::<2>().and_then(|h| self.owner(u16::from_le_bytes(*h))).unwrap_or(0);
        self.devices[i].acl_from_host(packet);
    }

    pub fn power_off(&mut self) {
        self.devices.iter_mut().for_each(Radio::power_off);
    }

    pub fn advance(&mut self, now: u64) {
        for i in 0..self.devices.len() {
            let before = self.devices[i].events.len();
            self.devices[i].advance(now);
            if self.devices[i].events.iter().skip(before).any(|e| connection_complete(e) == Some(0)) {
                for (j, other) in self.devices.iter_mut().enumerate() {
                    if j != i {
                        other.stop_initiating();
                    }
                }
            }
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.devices.iter().filter_map(Radio::next_deadline).min()
    }

    /// What the controller has for the host, from all devices.
    pub fn take_events(&mut self) -> Vec<Vec<u8>> {
        self.devices.iter_mut().flat_map(|d| d.events.drain(..).collect::<Vec<_>>()).collect()
    }

    pub fn take_acl(&mut self) -> Vec<Vec<u8>> {
        self.devices.iter_mut().flat_map(|d| d.acl.drain(..).collect::<Vec<_>>()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radio::{Bond, Config, HANDLE};

    fn cmd(opcode: u16, params: &[u8]) -> Vec<u8> {
        let mut c = opcode.to_le_bytes().to_vec();
        c.push(params.len() as u8);
        c.extend_from_slice(params);
        c
    }

    fn air() -> Air {
        let bond = Bond { ediv: 0x1234, rand: [1; 8], ltk: [0x7E; 16] };
        let keyboard = Radio::new(Config { bond: Some(bond), ..Config::default() });
        let mouse = Radio::new(Config {
            bond: Some(Bond { ltk: [0x3E; 16], ..bond }),
            kbd_addr: [0x03, 0, 0, 0, 0, 0xC0],
            handle: HANDLE + 1,
            mouse: true,
            ..Config::default()
        });
        Air::new(vec![keyboard, mouse])
    }

    #[test]
    fn one_controller_two_devices() {
        let mut a = air();
        // Answered once.
        a.command(&cmd(0x0C03, &[]));
        a.advance(10);
        let events = a.take_events();
        assert_eq!(events.iter().filter(|e| e[0] == 0x0E).count(), 1, "{events:02x?}");
        // LE meta, disconnection complete, encryption change; the LE
        // connection events.
        a.command(&cmd(0x0C01, &((1u64 << 61) | (1 << 4) | (1 << 7)).to_le_bytes()));
        a.command(&cmd(0x2001, &0x0205u64.to_le_bytes()));
        a.take_events();
        // Both on the accept list, both woken: one connection, the other
        // device waits for the next LE Create Connection.
        for addr in [[0x01, 0, 0, 0, 0, 0xC0], [0x03, 0, 0, 0, 0, 0xC0]] {
            let mut p = vec![0x01];
            p.extend_from_slice(&addr);
            a.command(&cmd(0x2011, &p));
        }
        let mut create = vec![0x60, 0, 0x30, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        for v in [12u16, 24, 0, 400, 0, 0] {
            create.extend_from_slice(&v.to_le_bytes());
        }
        a.command(&cmd(0x200D, &create));
        a.devices[0].wake();
        a.devices[1].wake();
        a.advance(3000);
        let connected: Vec<_> = a.take_events().into_iter().filter(|e| connection_complete(e) == Some(0)).collect();
        assert_eq!(connected.len(), 1, "{connected:02x?}");
        assert_eq!(a.devices.iter().filter(|d| d.is_connected()).count(), 1);
        a.command(&cmd(0x200D, &create));
        a.advance(6000);
        assert!(a.devices.iter().all(Radio::is_connected));
        // Per-link commands go to the link's device: a disconnect of the
        // mouse's handle leaves the keyboard connected.
        let [lo, hi] = (HANDLE + 1).to_le_bytes();
        a.command(&cmd(0x0406, &[lo, hi, 0x13]));
        a.advance(6100);
        assert!(a.devices[0].is_connected() && !a.devices[1].is_connected());
    }
}
