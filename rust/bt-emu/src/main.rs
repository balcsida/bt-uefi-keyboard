//! `bt-emu`: the emulated MT7922 and keyboard, as a program QEMU's
//! `usb-redir` device connects to.
//!
//! ```text
//! bt-emu --socket PATH [--bond FILE] [--state FILE] [--mouse] [--mouse-bond FILE] [--mouse-state FILE]
//!        [--script FILE] [--screen FILE] [--log FILE] [--quiet] [--timeout SECONDS]
//!
//! qemu ... -chardev socket,id=emu,path=PATH -device usb-redir,chardev=emu
//! ```
//!
//! `--bond`: a bond file as `scripts/export-bond.sh` writes it. It gives
//! the controller's address, the keyboard's address, and the key the
//! keyboard holds for this host. Without it the keyboard has no bond.
//! `--state`: where the keyboard keeps its bond between runs, so that a
//! pairing made in one boot of the guest is still there at the next. If
//! the file exists, the bond in it (or its absence) replaces the one of
//! `--bond`; it is rewritten whenever the keyboard's bond changes.
//! `--mouse`: a mouse in range too, at C0:00:00:00:00:03 unless its bond
//! file says otherwise (`--mouse-bond`, `--mouse-state`: as for the
//! keyboard; either of them implies `--mouse`). It has link handle 0x0201
//! and pairs by Just Works; a script's `device mouse` makes its steps act
//! on it.
//! `--script`: what the keyboard's user does (see `script.rs`). The
//! program ends when QEMU closes the connection, and exits with 1 if a
//! step of the script failed.
//! `--screen`: the file QEMU writes the guest's serial console to, for the
//! script's `read-passkey` (the keyboard's user reads the passkey off the
//! PC's screen).

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use bt_emu::air::Air;
use bt_emu::radio::{Bond, Config, Radio, HANDLE};
use bt_emu::script::{self, Script};
use bt_emu::usbdev::{FromHost, UsbDev};
use bt_emu::usbredir::{self, Framer};
use bt_emu::{log, note};

#[derive(Default)]
struct Args {
    socket: Option<PathBuf>,
    bond: Option<PathBuf>,
    state: Option<PathBuf>,
    mouse: bool,
    mouse_bond: Option<PathBuf>,
    mouse_state: Option<PathBuf>,
    script: Option<PathBuf>,
    screen: Option<PathBuf>,
    log: Option<PathBuf>,
    quiet: bool,
    timeout_s: Option<u64>,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: bt-emu --socket PATH [--bond FILE] [--state FILE] [--mouse] [--mouse-bond FILE] [--mouse-state FILE] [--script FILE] [--screen FILE] [--log FILE] [--quiet] [--timeout SECONDS]"
    );
    ExitCode::from(2)
}

fn parse_args() -> Option<Args> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--socket" => args.socket = Some(it.next()?.into()),
            "--bond" => args.bond = Some(it.next()?.into()),
            "--state" => args.state = Some(it.next()?.into()),
            "--mouse" => args.mouse = true,
            "--mouse-bond" => args.mouse_bond = Some(it.next()?.into()),
            "--mouse-state" => args.mouse_state = Some(it.next()?.into()),
            "--script" => args.script = Some(it.next()?.into()),
            "--log" => args.log = Some(it.next()?.into()),
            "--quiet" => args.quiet = true,
            "--timeout" => args.timeout_s = Some(it.next()?.parse().ok()?),
            "--screen" => args.screen = Some(it.next()?.into()),
            _ => return None,
        }
    }
    args.socket.is_some().then_some(args)
}

fn config_from_bond(text: &str) -> Result<Config, String> {
    let bond = uefi_bt::bond::ExportedBond::parse(text).map_err(|e| format!("{e}"))?;
    Ok(Config {
        bd_addr: bond.adapter,
        kbd_addr: bond.peer,
        kbd_random: bond.peer_is_random,
        bond: Some(Bond { ediv: bond.ediv, rand: bond.rand_bytes(), ltk: bond.ltk }),
        ..Config::default()
    })
}

/// A device's configuration: from its bond file, then its state file.
fn device_config(bond: &Option<PathBuf>, state: &Option<PathBuf>, base: Config) -> Result<Config, String> {
    let mut cfg = match bond {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            Config { handle: base.handle, mouse: base.mouse, ..config_from_bond(&text).map_err(|e| format!("{}: {e}", path.display()))? }
        }
        None => base,
    };
    if let Some(text) = state.as_ref().and_then(|path| std::fs::read_to_string(path).ok()) {
        cfg.bond = Bond::from_text(&text).map_err(|e| format!("{}: {e}", state.as_ref().unwrap().display()))?;
    }
    Ok(cfg)
}

fn run(args: Args) -> Result<bool, String> {
    let cfg = device_config(&args.bond, &args.state, Config::default())?;
    let mut devices = vec![Radio::new(cfg.clone())];
    let mut states = vec![args.state.clone()];
    if args.mouse || args.mouse_bond.is_some() || args.mouse_state.is_some() {
        let base = Config { bd_addr: cfg.bd_addr, kbd_addr: [0x03, 0, 0, 0, 0, 0xC0], handle: HANDLE + 1, mouse: true, ..Config::default() };
        let mouse = device_config(&args.mouse_bond, &args.mouse_state, base)?;
        if mouse.bd_addr != cfg.bd_addr {
            return Err(String::from("the keyboard's and the mouse's bonds are for different controllers"));
        }
        devices.push(Radio::new(mouse));
        states.push(args.mouse_state.clone());
    }
    let mut saved: Vec<Option<Bond>> = devices.iter().map(|d| d.cfg.bond).collect();
    let steps = match &args.script {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            script::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => Vec::new(),
    };
    let mut script = Script::new(steps).with_screen(args.screen.clone());
    let mut air = Air::new(devices);
    let mut dev = UsbDev::new();

    let socket = args.socket.as_ref().unwrap();
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    let named: Vec<String> = air
        .devices
        .iter()
        .map(|d| {
            format!(
                "a {} at {} ({})",
                if d.cfg.mouse { "mouse" } else { "keyboard" },
                uefi_bt::bond::addr_text(&d.cfg.kbd_addr),
                if d.cfg.bond.is_some() { "bonded to this controller" } else { "not bonded" }
            )
        })
        .collect();
    note!("bt-emu: an MT7922 at {}, {}; waiting for QEMU on {}", uefi_bt::bond::addr_text(&cfg.bd_addr), named.join(", "), socket.display());
    let (stream, _) = listener.accept().map_err(|e| format!("accepting QEMU's connection: {e}"))?;
    let mut writer = stream.try_clone().map_err(|e| format!("{e}"))?;
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    std::thread::spawn(move || {
        let mut stream = stream;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(None);
                    return;
                }
                Ok(n) => {
                    if tx.send(Some(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let start = Instant::now();
    let now_ms = || start.elapsed().as_millis() as u64;
    let mut framer = Framer::default();
    let mut script_wake: Option<u64> = Some(0);
    let mut gone = false;
    while !gone && !script.quit {
        let now = now_ms();
        if args.timeout_s.is_some_and(|limit| now >= limit * 1000) {
            note!("bt-emu: time limit reached");
            break;
        }
        let wake = [air.next_deadline(), script_wake].into_iter().flatten().fold(now + 50, u64::min);
        match rx.recv_timeout(Duration::from_millis(wake.saturating_sub(now))) {
            Ok(Some(bytes)) => framer.push(&bytes),
            Ok(None) | Err(RecvTimeoutError::Disconnected) => gone = true,
            Err(RecvTimeoutError::Timeout) => {}
        }
        while let Ok(more) = rx.try_recv() {
            match more {
                Some(bytes) => framer.push(&bytes),
                None => gone = true,
            }
        }
        let now = now_ms();
        air.advance(now);
        while let Some(packet) = framer.next()? {
            if packet.kind == usbredir::HELLO {
                let caps = usbredir::hello_caps(&packet.body).unwrap_or(0);
                if caps & usbredir::NEEDED_CAPS != usbredir::NEEDED_CAPS {
                    return Err(format!("QEMU's usbredir capabilities ({caps:#x}) lack what this needs ({:#x})", usbredir::NEEDED_CAPS));
                }
                let version = String::from_utf8_lossy(&packet.body[..packet.body.len().min(64)]);
                note!("usb: connected to {} (capabilities {caps:#x})", version.trim_end_matches('\0'));
                writer.write_all(&usbredir::hello("bt-emu 0.1")).map_err(|e| format!("{e}"))?;
                framer.ids64 = true;
                dev.announce();
            } else {
                dev.handle(&packet);
            }
            for message in dev.from_host.drain(..) {
                match message {
                    FromHost::Command(command) => air.command(&command),
                    FromHost::Acl(packet) => air.acl_from_host(&packet),
                    FromHost::PowerOff => air.power_off(),
                }
            }
        }
        script_wake = script.run(now, &mut air, &mut dev);
        for (i, d) in air.devices.iter().enumerate() {
            if d.cfg.bond != saved[i] {
                saved[i] = d.cfg.bond;
                if let Some(path) = &states[i] {
                    if let Err(e) = std::fs::write(path, Bond::to_text(&saved[i])) {
                        note!("bt-emu: writing {} failed: {e}", path.display());
                    }
                }
            }
        }
        // What the script or the host just started may be due at once.
        air.advance(now);
        for event in air.take_events() {
            dev.push_event(event);
        }
        for packet in air.take_acl() {
            dev.push_acl(packet);
        }
        dev.flush();
        for wire in dev.out.drain(..) {
            if writer.write_all(&wire).is_err() {
                gone = true;
                break;
            }
        }
    }

    let (s, f) = (&dev.stats, &air.devices[0].facts);
    note!(
        "summary: usb: {} control transfers, {} HCI commands, {} WMT commands, {} events, {} ACL packets out, {} ACL transfers in ({} merged, {} packets split, {} requeued after a cancel, {} lost to one), {} reads cancelled, {} requests stalled",
        s.control, f.commands, s.wmt_commands, s.events, s.acl_out, s.acl_in_transfers, s.merged_transfers, s.split_packets, s.requeued, s.lost, s.cancelled_reads, s.stalls
    );
    note!(
        "summary: link: {} connections, {} encryptions ({} refused, {} MIC failures), {} ATT requests, {} key reports sent, {} pairing packets from the host, {} disconnects by the host, {} by the keyboard, {} parameter requests ({} accepted)",
        f.connections, f.encryptions, f.encryptions_refused, f.mic_failures, f.att_requests, f.key_reports_sent, f.smp_from_host, f.host_disconnects, f.kbd_disconnects, f.param_requests, f.param_accepted
    );
    for d in &air.devices[1..] {
        let f = &d.facts;
        note!(
            "summary: mouse: {} connections, {} encryptions ({} refused), {} ATT requests, {} reports sent, {} pairing packets from the host, {} disconnects by the host, {} by the mouse",
            f.connections, f.encryptions, f.encryptions_refused, f.att_requests, f.key_reports_sent, f.smp_from_host, f.host_disconnects, f.kbd_disconnects
        );
    }
    if !f.unknown_commands.is_empty() {
        note!("summary: HCI commands that aren't emulated: {:04x?}", f.unknown_commands);
    }
    let position = match script.line() {
        Some(line) if !script.quit => format!("stopped at line {line}"),
        _ => String::from("ran to its end"),
    };
    note!("summary: script: {position}, {} failed", script.failures);
    Ok(script.line().is_none_or(|_| script.quit) && script.failures == 0)
}

fn main() -> ExitCode {
    let Some(args) = parse_args() else { return usage() };
    if let Err(e) = log::init(args.log.as_deref(), args.quiet) {
        eprintln!("bt-emu: opening the log failed: {e}");
        return ExitCode::from(2);
    }
    match run(args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            note!("bt-emu: {e}");
            eprintln!("bt-emu: {e}");
            ExitCode::from(2)
        }
    }
}
