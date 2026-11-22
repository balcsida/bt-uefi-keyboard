//! The host-stack side: TrouBLE runs in this future, polled by the driver's
//! timer. It keeps the keyboard (and a mouse, if there is one) connected
//! and encrypted, discovers its HID service (or checks the keyboard layout
//! remembered from an earlier boot, see `cache`), and writes LED changes.
//! Reports do not pass through here: the driver reads them straight off
//! the HCI link (`uefi_bt::link`), which also catches the ones that arrive
//! while this side is still busy.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use core::convert::Infallible;
use core::future::{poll_fn, Future};
use core::pin::Pin;
use core::task::Poll;

use bt_hci::controller::ExternalController;
use bt_hci::param::{AddrKind, BdAddr};
use embassy_futures::select::{select, select4, Either, Either4};
use embassy_time::{with_timeout, Duration, Instant, Timer};
use trouble_host::prelude::*;
use uefi_bt::embassy::InboxTransport;
use uefi_bt::hid::{find_keyboard_report, find_mouse_report, KeyboardReport, MouseReport};
use uefi_bt::tap::{Slot, KEYBOARD, MOUSE, SLOTS};

pub type Ctrl = ExternalController<InboxTransport<'static>, 10>;
pub type Pool = DefaultPacketPool;

const UUID_HID_SERVICE: u16 = 0x1812;
const UUID_REPORT_MAP: u16 = 0x2A4B;
const UUID_REPORT: u16 = 0x2A4D;
const REPORT_TYPE_INPUT: u8 = 1;
const REPORT_TYPE_OUTPUT: u8 = 2;

/// Where the keys are: found once per driver start, used by the tick.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    /// Value handle of the keyboard input report.
    pub input: u16,
    pub report: KeyboardReport,
}

/// Where the mouse's reports are, and how to read them.
#[derive(Clone, Copy, Debug)]
pub struct MouseLayout {
    /// Value handle of the mouse input report.
    pub input: u16,
    pub report: MouseReport,
}

/// Shared between this future and the timer tick (both run at TPL_CALLBACK,
/// one after the other, so `Cell` is enough).
#[derive(Default)]
pub struct Shared {
    pub layout: Cell<Option<Layout>>,
    /// LED byte waiting to be written to the keyboard.
    pub leds: Cell<Option<u8>>,
    /// Per device (`uefi_bt::tap::Slot`): the connection the controller
    /// reported encrypted with its bond (the driver's tap sees every HCI
    /// event), whatever the host stack made of the report.
    pub encrypted: [Cell<Option<u16>>; SLOTS],
    /// The bonded keyboard: its address (least significant byte first)
    /// and whether it is a random one. None before a first pairing.
    pub keyboard: Cell<Option<([u8; 6], bool)>>,
    /// The bonded mouse, the same way; None without one.
    pub mouse: Cell<Option<([u8; 6], bool)>>,
    pub mouse_layout: Cell<Option<MouseLayout>>,
    /// Per device: data packets from it passed to the host stack so far
    /// (its answers), what tells a slow discovery from a stalled one.
    pub answers: [Cell<u32>; SLOTS],
    /// Key reports before this time (ms on the driver's clock) are what
    /// the keyboard had kept while its notifications were off: dropped.
    pub stale_until: Cell<u64>,
    /// Pairing in firmware.
    #[cfg(feature = "pairing")]
    pub pairing: crate::pair::PairShared,
}

/// How long the session trusts the host stack to register an encryption
/// the controller already reported, before going on without it.
const HOST_ENCRYPTION_GRACE: Duration = Duration::from_millis(500);

/// How long GATT discovery may go without an answer from the keyboard
/// before the connection is dropped and retried. Not a limit on the whole
/// of it: that takes 2-3 s on a fresh connection, but about 15 s once the
/// keyboard has moved to its slower connection parameters, 5 s in. After a
/// pairing in firmware it always has: on Nov 21 a limit of 10 s on the
/// whole cut the real keyboard's first discovery off.
const DISCOVERY_STALL: Duration = Duration::from_secs(10);

/// Ends when nothing has come from the device for [`DISCOVERY_STALL`].
async fn stalled(shared: &'static Shared, slot: Slot) {
    let mut seen = shared.answers[slot].get();
    let mut since = Instant::now();
    loop {
        Timer::after(Duration::from_millis(200)).await;
        let now = shared.answers[slot].get();
        if now != seen {
            seen = now;
            since = Instant::now();
        } else if since.elapsed() >= DISCOVERY_STALL {
            return;
        }
    }
}

/// Attribute handles found by discovery (or remembered from an earlier
/// boot), reused on every reconnect.
#[derive(Clone, Copy)]
pub struct Found {
    /// The input report's notification switch (CCCD).
    pub cccd: u16,
    /// The LED output report, if the keyboard has one.
    pub output: Option<u16>,
    /// The input report's Report Reference descriptor.
    pub reference: u16,
    pub layout: Layout,
    /// Checked against the keyboard since the driver started.
    pub verified: bool,
}

/// The mouse's input report and its notification switch, found by
/// discovery and reused on every reconnect.
#[derive(Clone, Copy)]
pub struct MouseFound {
    pub cccd: u16,
    pub layout: MouseLayout,
}

/// A bonded device, as the host stack takes its address.
fn address(device: Option<([u8; 6], bool)>) -> Option<Address> {
    let (addr, random) = device?;
    Some(Address::new(if random { AddrKind::RANDOM } else { AddrKind::PUBLIC }, BdAddr::new(addr)))
}

/// A device, for the log.
pub fn name(slot: Slot) -> &'static str {
    if slot == MOUSE { "mouse" } else { "keyboard" }
}

/// A bonded device, with what is known about it from earlier connections.
pub enum Device {
    Keyboard(Option<Found>),
    Mouse(Option<MouseFound>),
}

impl Device {
    fn slot(&self) -> Slot {
        match self {
            Self::Keyboard(_) => KEYBOARD,
            Self::Mouse(_) => MOUSE,
        }
    }
}

/// `remembered`: the layout from an earlier boot, already in `shared`.
/// The keyboard is the one in `shared`; without one (before a first
/// pairing) there is only the pairing offer to run, if this boot has one.
pub async fn run(stack: &'static Stack<'static, Ctrl, Pool>, shared: &'static Shared, remembered: Option<Found>) {
    let mut runner = stack.runner();
    #[allow(unused_mut)]
    let mut central = stack.central();
    let work = async {
        #[allow(unused_mut)]
        let mut found = remembered;
        // (A mouse is offered once the keyboard works: `keep_connected`.)
        #[cfg(feature = "pairing")]
        if shared.pairing.offered.get() && !shared.pairing.for_mouse() {
            if let Some(conn) = crate::pair::offer(stack, &mut central, shared).await {
                // A keyboard nothing is remembered about yet. The link is
                // encrypted already: the pairing saw to that.
                found = None;
                let result = serve(stack, &conn, shared, &mut found).await;
                finish(conn, &result, KEYBOARD).await;
            }
        }
        if shared.keyboard.get().is_none() && shared.mouse.get().is_none() {
            log::info!("no keyboard is paired with this PC: nothing more to do at this boot");
            return core::future::pending::<Infallible>().await;
        }
        keep_connected(stack, central, shared, found).await
    };
    match select(runner.run(), work).await {
        Either::First(result) => log::error!("host stack stopped: {result:?}"),
        Either::Second(never) => match never {},
    }
}

/// The connection parameters the driver asks for.
pub fn connect_params() -> RequestedConnParams {
    RequestedConnParams {
        min_connection_interval: Duration::from_millis(15),
        max_connection_interval: Duration::from_millis(30),
        max_latency: 0,
        min_event_length: Duration::from_secs(0),
        max_event_length: Duration::from_secs(0),
        supervision_timeout: Duration::from_secs(4),
    }
}

/// A connection's session is over: say why, and make sure the link is
/// gone before the next one.
async fn finish(conn: Connection<'static, Pool>, result: &Result<String, String>, slot: Slot) {
    match result {
        Ok(reason) => log::info!("{} disconnected: {reason}", name(slot)),
        Err(e) => log::warn!("{} session ended: {e}", name(slot)),
    }
    if conn.is_connected() {
        conn.disconnect();
        let _ = with_timeout(Duration::from_secs(3), async {
            loop {
                if let ConnectionEvent::Disconnected { .. } = conn.next().await {
                    break;
                }
            }
        })
        .await;
    }
}

/// A device's session: one connection, to its end. It gives back what it
/// learned of the device, how the connection ended, and whether the link
/// was usable.
type Session = Pin<Box<dyn Future<Output = (Device, Result<String, String>, bool)>>>;

/// `paired`: the link was paired just now, and is encrypted already.
async fn session(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: Connection<'static, Pool>,
    shared: &'static Shared,
    mut device: Device,
    paired: bool,
) -> (Device, Result<String, String>, bool) {
    let slot = device.slot();
    let mut encrypted = paired;
    let result = if paired {
        serve_device(stack, &conn, shared, &mut device).await
    } else {
        connected(stack, &conn, shared, &mut device, &mut encrypted).await
    };
    finish(conn, &result, slot).await;
    let known = if slot == MOUSE { shared.mouse_layout.get().is_some() } else { shared.layout.get().is_some() };
    (device, result, encrypted && known)
}

/// What ended a wait of [`keep_connected`].
enum Woke {
    Connected(Connection<'static, Pool>),
    /// A mouse paired just now, on this connection.
    #[cfg(feature = "pairing")]
    Paired(Connection<'static, Pool>),
    /// Connecting failed. (TrouBLE cancels the controller's attempt then:
    /// one that a cancelled earlier attempt left running ends too.)
    Failed(String),
    /// A session ended, or a wait is over: time to look again.
    Look,
}

/// Keep the bonded devices connected, and serve each connection to its
/// end. The controller makes one connection at a time (one LE Create
/// Connection, to the devices on its accept list), so this waits for
/// whichever device that isn't connected comes first, while the sessions
/// of those that are go on. A mouse offered for pairing (`crate::pair`) is
/// looked for once the keyboard works: the user confirms it on the
/// keyboard. The scan takes the controller's one connection attempt, so a
/// session that ends calls the offer off until its device is back, unless
/// a pairing is under way (it has limits of its own).
async fn keep_connected(
    stack: &'static Stack<'static, Ctrl, Pool>,
    mut central: Central<'static, Ctrl, Pool>,
    shared: &'static Shared,
    remembered: Option<Found>,
) -> Infallible {
    let mut idle: [Option<Device>; SLOTS] = [Some(Device::Keyboard(remembered)), Some(Device::Mouse(None))];
    let mut sessions: [Option<Session>; SLOTS] = [None, None];
    let mut failures = [0u32; SLOTS];
    let mut not_before = [Instant::MIN; SLOTS];
    let mut connect_not_before = Instant::MIN;
    let mut said = [false; SLOTS];
    loop {
        let now = Instant::now();
        let bonded = [shared.keyboard.get(), shared.mouse.get()];
        let mut accept: Vec<Address> = Vec::new();
        let mut look_at = Instant::MAX;
        for slot in 0..SLOTS {
            let Some(addr) = address(bonded[slot]).filter(|_| sessions[slot].is_none()) else { continue };
            if not_before[slot] > now {
                look_at = look_at.min(not_before[slot]);
                continue;
            }
            if !core::mem::replace(&mut said[slot], true) {
                log::info!(
                    "{}",
                    if slot == MOUSE {
                        "waiting for the mouse to connect (move it or press a button on it)"
                    } else {
                        "waiting for the keyboard to connect (press a key on it)"
                    }
                );
            }
            accept.push(addr);
        }
        // The keyboard works: a mouse can be confirmed on it.
        #[cfg(feature = "pairing")]
        let ready = || shared.pairing.go.get() && shared.encrypted[KEYBOARD].get().is_some() && shared.layout.get().is_some();
        #[cfg(feature = "pairing")]
        let offer = shared.pairing.offered.get() && shared.pairing.for_mouse() && !shared.pairing.over.get();
        #[cfg(feature = "pairing")]
        let pair_now = offer && ready();
        let woke = {
            let config = ConnectConfig {
                scan_config: ScanConfig { filter_accept_list: &accept, ..ScanConfig::default() },
                connect_params: connect_params(),
            };
            let central = &mut central;
            let connect = async {
                #[cfg(feature = "pairing")]
                if pair_now {
                    return match crate::pair::offer(stack, central, shared).await {
                        Some(conn) => Woke::Paired(conn),
                        None => Woke::Look,
                    };
                }
                if accept.is_empty() {
                    return core::future::pending().await;
                }
                Timer::at(connect_not_before).await;
                match central.connect(&config).await {
                    Ok(conn) => Woke::Connected(conn),
                    Err(e) => Woke::Failed(alloc::format!("{e:?}")),
                }
            };
            let ended = poll_fn(|cx| {
                let mut any = false;
                for slot in 0..SLOTS {
                    let Some(Poll::Ready((device, result, usable))) = sessions[slot].as_mut().map(|s| s.as_mut().poll(cx)) else { continue };
                    sessions[slot] = None;
                    idle[slot] = Some(device);
                    // A link that carried reports ends normally (the
                    // device's idle timeout, say): wait for the next key
                    // press at once, since the keyboard keeps presses for
                    // the reconnection. Backing off is only for links that
                    // never worked (on Nov 2 a 4-6 s pause here, after
                    // every 10 s session, held keys back that long).
                    failures[slot] = if result.is_ok() || usable { 0 } else { failures[slot] + 1 };
                    if failures[slot] > 0 {
                        not_before[slot] = Instant::now() + Duration::from_secs(1 << (failures[slot] - 1).min(3));
                    }
                    any = true;
                }
                #[cfg(feature = "pairing")]
                let busy = pair_now && shared.pairing.busy.get();
                #[cfg(not(feature = "pairing"))]
                let busy = false;
                if any && !busy { Poll::Ready(Woke::Look) } else { Poll::Pending }
            });
            // A mouse offer that waits for the keyboard: look again once
            // it works.
            let due = async {
                #[cfg(feature = "pairing")]
                if offer && !pair_now {
                    while !ready() {
                        Timer::after(Duration::from_millis(100)).await;
                    }
                    return;
                }
                core::future::pending::<()>().await
            };
            match select4(connect, ended, Timer::at(look_at), due).await {
                Either4::First(woke) | Either4::Second(woke) => woke,
                Either4::Third(()) | Either4::Fourth(()) => Woke::Look,
            }
        };
        match woke {
            Woke::Connected(conn) => {
                let peer = conn.peer_address();
                let Some(slot) = (0..SLOTS).find(|&s| address(bonded[s]) == Some(peer) && idle[s].is_some()) else {
                    // (The accept list has only devices waiting here.)
                    log::warn!("a connection to a device nothing waits for: closing it");
                    conn.disconnect();
                    continue;
                };
                said[slot] = false;
                let device = idle[slot].take().expect("a waiting device");
                sessions[slot] = Some(Box::pin(session(stack, conn, shared, device, false)));
            }
            // (A boot that pairs a mouse has none before: its slot is free.)
            #[cfg(feature = "pairing")]
            Woke::Paired(conn) => match idle[MOUSE].take() {
                Some(device) => sessions[MOUSE] = Some(Box::pin(session(stack, conn, shared, device, true))),
                None => {
                    log::warn!("a mouse paired while another mouse was connected: closing the new link");
                    conn.disconnect();
                }
            },
            Woke::Failed(why) => {
                log::warn!("connecting failed: {why}");
                connect_not_before = Instant::now() + Duration::from_secs(2);
            }
            Woke::Look => {}
        }
    }
}

/// How the session learned that the link is encrypted with the bonded key.
/// Always from the driver's tap; the host stack may or may not agree.
enum Encryption {
    /// The tap saw it, and the host stack registered it too.
    Host,
    /// Only the tap saw it: the host stack didn't register it.
    ControllerOnly,
}

/// Wait until the link is encrypted with the bonded key. Connection
/// parameter requests are kept in `params` and answered by the caller
/// afterwards: answering means waiting on HCI commands and an L2CAP reply,
/// and nothing may hold up this loop meanwhile.
///
/// Only the driver's tap decides: the controller reported this connection
/// encrypted, after LE Enable Encryption with the bonded key
/// (`uefi_bt::tap`). The host stack's word alone doesn't count, as TrouBLE
/// 0.8 reports a resumed bond the way it reports a fresh pairing: its
/// central pairing machine waits for the bonded encryption, ends in Success
/// and sends PairingComplete with the stored bond (then Encrypted). A fresh
/// pairing can't get past the tap: its SMP packets are dropped, and LE
/// Enable Encryption with a new key is refused. If the host stack reports
/// an encryption the tap doesn't confirm, the session ends.
async fn wait_encrypted(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: &Connection<'static, Pool>,
    shared: &'static Shared,
    slot: Slot,
    params: &mut Option<ConnectionParamsRequest>,
) -> Result<Encryption, String> {
    let handle = conn.handle().raw();
    let mut reported_at: Option<Instant> = None;
    let mut host_at: Option<Instant> = None;
    loop {
        if host_at.is_none() && conn.security_level().is_ok_and(|level| level != SecurityLevel::NoEncryption) {
            host_at = Some(Instant::now());
        }
        let tap = shared.encrypted[slot].get() == Some(handle);
        match (host_at, tap) {
            (Some(_), true) => return Ok(Encryption::Host),
            (Some(at), false) if at.elapsed() >= HOST_ENCRYPTION_GRACE => {
                return Err(String::from(
                    "the host stack reports an encryption the driver didn't see with the bonded key",
                ));
            }
            (None, true) => {
                let at = *reported_at.get_or_insert_with(Instant::now);
                if at.elapsed() >= HOST_ENCRYPTION_GRACE {
                    return Ok(Encryption::ControllerOnly);
                }
            }
            _ => {}
        }
        match select(conn.next(), Timer::after(Duration::from_millis(20))).await {
            Either::First(event) => match event {
                // A resumed bond, as TrouBLE reports it; the tap decides.
                ConnectionEvent::Encrypted { .. } | ConnectionEvent::PairingComplete { .. } => {
                    host_at.get_or_insert_with(Instant::now);
                }
                ConnectionEvent::PairingFailed(e) => return Err(alloc::format!("encryption failed: {e:?}")),
                ConnectionEvent::BondLost => return Err(alloc::format!("the {} rejected the stored key", name(slot))),
                ConnectionEvent::Disconnected { reason } => return Err(alloc::format!("disconnected: {reason:?}")),
                ConnectionEvent::RequestConnectionParams(req) => {
                    if let Some(older) = params.replace(req) {
                        let _ = older.reject(stack).await;
                    }
                }
                _ => {}
            },
            Either::Second(()) => {}
        }
    }
}

/// Trouble with GATT on a link whose keys already work (they come through
/// the driver's tap, with the known layout): keep the link rather than drop
/// it and the keys typed meanwhile. `connected`'s `watch` goes on answering
/// the connection's events and ends the session when the link goes. LED
/// updates stay off until the next connection.
async fn keep_link(shared: &'static Shared, why: String) -> Result<String, String> {
    if shared.layout.get().is_none() {
        return Err(why);
    }
    log::warn!("{why}; keeping the link: keys still work, LED updates are off until it reconnects");
    core::future::pending().await
}

/// A connection interval or timeout for the log: "7.5 ms".
fn ms(d: Duration) -> String {
    let us = d.as_micros();
    if us % 1000 == 0 { alloc::format!("{} ms", us / 1000) } else { alloc::format!("{}.{} ms", us / 1000, us % 1000 / 100) }
}

/// Accept a device's connection parameter request, and say so.
pub(crate) async fn answer(stack: &'static Stack<'static, Ctrl, Pool>, req: ConnectionParamsRequest, slot: Slot) {
    let p = req.params().clone();
    let result = req.accept(None, stack).await;
    let asked = alloc::format!(
        "interval {}-{}, latency {}, timeout {}",
        ms(p.min_connection_interval),
        ms(p.max_connection_interval),
        p.max_latency,
        ms(p.supervision_timeout)
    );
    let who = name(slot);
    match result {
        Ok(()) => log::info!("the {who} asked for new connection parameters ({asked}): accepted"),
        Err(e) => log::warn!("the {who} asked for new connection parameters ({asked}): accepting failed: {e:?}"),
    }
}

/// One connection, from encryption to disconnection. `Ok` carries the
/// disconnect reason. `encrypted` is set once the link is encrypted.
async fn connected(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: &Connection<'static, Pool>,
    shared: &'static Shared,
    device: &mut Device,
    encrypted: &mut bool,
) -> Result<String, String> {
    let slot = device.slot();
    conn.request_security().map_err(|e| alloc::format!("requesting encryption failed: {e:?}"))?;
    let mut params = None;
    let how = match with_timeout(Duration::from_secs(10), wait_encrypted(stack, conn, shared, slot, &mut params)).await {
        Ok(result) => result?,
        Err(_) => return Err(String::from("no encryption within 10 s")),
    };
    *encrypted = true;
    match how {
        Encryption::Host => log::info!("encryption confirmed by the host stack"),
        Encryption::ControllerOnly => log::warn!(
            "the host stack didn't register the encryption the controller reported; going on without it"
        ),
    }
    if let Some(req) = params.take() {
        answer(stack, req, slot).await;
    }
    serve_device(stack, conn, shared, device).await
}

async fn serve_device(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: &Connection<'static, Pool>,
    shared: &'static Shared,
    device: &mut Device,
) -> Result<String, String> {
    match device {
        Device::Keyboard(found) => serve(stack, conn, shared, found).await,
        Device::Mouse(found) => serve_mouse(stack, conn, shared, found).await,
    }
}

/// An encrypted connection, to its end: the keyboard's layout (checked,
/// or discovered), its notifications, the LED writes, and its requests.
async fn serve(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: &Connection<'static, Pool>,
    shared: &'static Shared,
    found: &mut Option<Found>,
) -> Result<String, String> {
    let gatt = async {
        let client = match GattClient::<Ctrl, Pool, 8>::new(stack, conn).await {
            Ok(client) => client,
            Err(e) => return keep_link(shared, alloc::format!("starting the GATT client failed: {e:?}")).await,
        };
        // Layout check (or discovery) and the notification switch.
        let setup = async {
            if let Some(f) = found.as_mut().filter(|f| !f.verified) {
                if still_matches(&client, f).await? {
                    log::info!("the remembered keyboard layout still matches");
                    f.verified = true;
                } else {
                    // Keys already decoded with it can't be taken back; the
                    // tick stashes new ones until discovery is done.
                    log::warn!("the keyboard's layout changed since it was remembered: discovering it again");
                    shared.layout.set(None);
                    *found = None;
                    crate::cache::forget();
                }
            }
            let f = match *found {
                Some(f) => {
                    notifications_on(&client, f.cccd, shared).await?;
                    f
                }
                None => {
                    // A stalled one (Nov 3: about half the responses, then
                    // none) ends the connection, so the keyboard reconnects
                    // and tries again.
                    let (f, others) = match select(discover(&client), stalled(shared, KEYBOARD)).await {
                        Either::First(result) => result?,
                        Either::Second(()) => {
                            return Err(alloc::format!(
                                "discovery stalled: no answer from the keyboard for {} s: reconnecting",
                                DISCOVERY_STALL.as_secs()
                            ));
                        }
                    };
                    log::info!("keyboard input report at {:#06x}: {:?}", f.layout.input, f.layout.report);
                    shared.layout.set(Some(f.layout));
                    notifications_on(&client, f.cccd, shared).await?;
                    subscribe_to_the_rest(&client, &others).await?;
                    // Remembered only now: a connection lost before this
                    // point discovers, and subscribes, again.
                    *found = Some(f);
                    crate::cache::store(&f, shared.keyboard.get());
                    f
                }
            };
            Ok(f)
        };
        let session = async {
            match setup.await {
                Ok(f) => match leds(&client, f.output, shared).await {},
                // The GATT client keeps running here, so ATT traffic still
                // flows.
                Err(why) => keep_link(shared, why).await,
            }
        };
        match select(client.task(), session).await {
            Either::First(Err(BleHostError::BleHost(Error::Disconnected))) => Ok(String::from("link lost")),
            Either::First(other) => keep_link(shared, alloc::format!("GATT client stopped: {other:?}")).await,
            Either::Second(result) => result,
        }
    };
    // The connection's events are answered from here to the end of the
    // connection, also while the GATT client starts (its MTU exchange) and
    // the setup runs: a keyboard may hold back its GATT responses until its
    // connection parameter request is answered (Nov 3: a first discovery
    // stalled for 30 s, the request still unanswered when it timed out).
    match select(watch(stack, conn, KEYBOARD), gatt).await {
        Either::First(reason) => Ok(reason),
        Either::Second(result) => result,
    }
}

/// An encrypted connection to the mouse, to its end: its input report
/// (discovered once per driver start) and the report's notifications.
async fn serve_mouse(
    stack: &'static Stack<'static, Ctrl, Pool>,
    conn: &Connection<'static, Pool>,
    shared: &'static Shared,
    found: &mut Option<MouseFound>,
) -> Result<String, String> {
    let gatt = async {
        let client = GattClient::<Ctrl, Pool, 8>::new(stack, conn)
            .await
            .map_err(|e| alloc::format!("starting the GATT client failed: {e:?}"))?;
        let setup = async {
            let f = match *found {
                Some(f) => f,
                None => {
                    let f = match select(discover_mouse(&client), stalled(shared, MOUSE)).await {
                        Either::First(result) => result?,
                        Either::Second(()) => {
                            return Err(alloc::format!(
                                "discovery stalled: no answer from the mouse for {} s: reconnecting",
                                DISCOVERY_STALL.as_secs()
                            ));
                        }
                    };
                    log::info!("mouse input report at {:#06x}: {:?}", f.layout.input, f.layout.report);
                    *found = Some(f);
                    f
                }
            };
            shared.mouse_layout.set(Some(f.layout));
            let mut value = [0u8; 2];
            if !matches!(client.read_handle(f.cccd, &mut value).await, Ok(2) if value[0] & 1 != 0) {
                log::info!("turning mouse report notifications on");
                client.write_handle(f.cccd, &[1, 0]).await.map_err(|e| alloc::format!("turning notifications on failed: {e:?}"))?;
            }
            core::future::pending::<Result<String, String>>().await
        };
        match select(client.task(), setup).await {
            Either::First(Err(BleHostError::BleHost(Error::Disconnected))) => Ok(String::from("link lost")),
            Either::First(other) => Err(alloc::format!("GATT client stopped: {other:?}")),
            Either::Second(result) => result,
        }
    };
    match select(watch(stack, conn, MOUSE), gatt).await {
        Either::First(reason) => Ok(reason),
        Either::Second(result) => result,
    }
}

/// Is the remembered input report still where it was? Its Report Reference
/// must still say "input report, this ID". `Err` if the link failed.
async fn still_matches(client: &GattClient<'_, Ctrl, Pool, 8>, f: &Found) -> Result<bool, String> {
    let mut value = [0u8; 2];
    match client.read_handle(f.reference, &mut value).await {
        Ok(2) => Ok(value[1] == REPORT_TYPE_INPUT && f.layout.report.report_id.is_none_or(|id| id == value[0])),
        Ok(_) | Err(BleHostError::BleHost(Error::Att(_))) => Ok(false),
        Err(e) => Err(alloc::format!("checking the remembered layout failed: {e:?}")),
    }
}

/// Connection events until the link goes: parameter requests are
/// answered at once.
async fn watch(stack: &'static Stack<'static, Ctrl, Pool>, conn: &Connection<'static, Pool>, slot: Slot) -> String {
    loop {
        match conn.next().await {
            ConnectionEvent::Disconnected { reason } => return alloc::format!("{reason:?}"),
            ConnectionEvent::RequestConnectionParams(req) => answer(stack, req, slot).await,
            _ => {}
        }
    }
}

/// Write LED changes requested by the tick (Caps/Num/Scroll Lock).
async fn leds(client: &GattClient<'_, Ctrl, Pool, 8>, output: Option<u16>, shared: &'static Shared) -> Infallible {
    loop {
        Timer::after(Duration::from_millis(30)).await;
        if let (Some(bits), Some(output)) = (shared.leds.take(), output) {
            if let Err(e) = client.write_handle_without_response(output, &[bits]).await {
                log::warn!("writing the LED report failed: {e:?}");
            }
        }
    }
}

/// Turn the notifications of the keyboard's other input reports on (media
/// keys and the like), once per bond. The driver has no use for them, but
/// every OS subscribes to all of them, and a keyboard may take that for
/// the sign of a working host: the real one asks for the connection
/// parameters it settles on in the moment its first input report is
/// subscribed to (seen with Linux, Nov 21). A bond made by an OS has them
/// on already.
async fn subscribe_to_the_rest(client: &GattClient<'_, Ctrl, Pool, 8>, cccds: &[u16]) -> Result<(), String> {
    if !cccds.is_empty() {
        log::info!("turning the notifications of the keyboard's {} other input reports on, as an OS does", cccds.len());
    }
    for &cccd in cccds {
        match client.write_handle(cccd, &[1, 0]).await {
            Ok(()) => {}
            Err(BleHostError::BleHost(Error::Att(e))) => log::warn!("the keyboard refused the write to {cccd:#06x}: {e:?}"),
            Err(e) => return Err(alloc::format!("turning the other input reports' notifications on failed: {e:?}")),
        }
    }
    Ok(())
}

/// How long after its notifications were turned on a keyboard's key
/// reports are taken for kept ones.
const STALE_KEYS_MS: u64 = 1000;

/// Make sure the keyboard notifies key reports to this host. The keyboard
/// stores this per bonded host (and Linux already turned it on), so it is
/// written only if it is off.
async fn notifications_on(client: &GattClient<'_, Ctrl, Pool, 8>, cccd: u16, shared: &Shared) -> Result<(), String> {
    let mut value = [0u8; 2];
    let on = matches!(client.read_handle(cccd, &mut value).await, Ok(2) if value[0] & 1 != 0);
    if !on {
        log::info!("turning keyboard report notifications on");
        // The keyboard keeps what was typed while they were off, and sends
        // it now: after a pairing, the passkey and its Enter (Nov 21: they
        // ended the shell's countdown). None of it was meant as typing.
        shared.stale_until.set(u64::MAX);
        let written = client.write_handle(cccd, &[1, 0]).await;
        shared.stale_until.set(uefi_bt::clock::now_ms() + STALE_KEYS_MS);
        written.map_err(|e| alloc::format!("turning notifications on failed: {e:?}"))?;
    }
    Ok(())
}

/// A Report characteristic of the HID service, with what its Report
/// Reference descriptor says: report ID and type.
struct ReportChar {
    handle: u16,
    cccd: Option<u16>,
    reference: u16,
    id: u8,
    kind: u8,
}

/// The HID service's Report Map and Report characteristics.
async fn hid_reports(client: &GattClient<'_, Ctrl, Pool, 8>, slot: Slot) -> Result<(Vec<u8>, Vec<ReportChar>), String> {
    let services = client
        .services_by_uuid(&Uuid::new_short(UUID_HID_SERVICE))
        .await
        .map_err(|e| alloc::format!("HID service discovery failed: {e:?}"))?;
    let service = services.first().ok_or_else(|| alloc::format!("the {} has no HID service", name(slot)))?;
    let chars = client
        .characteristics::<32>(service)
        .await
        .map_err(|e| alloc::format!("characteristic discovery failed: {e:?}"))?;

    let map = chars
        .iter()
        .find(|c| c.uuid == Uuid::new_short(UUID_REPORT_MAP))
        .ok_or_else(|| String::from("no Report Map"))?;
    let mut buf = [0u8; 1024];
    let len = client.read_handle(map.handle, &mut buf).await.map_err(|e| alloc::format!("reading the Report Map failed: {e:?}"))?;

    let mut reports = Vec::new();
    for c in chars.iter().filter(|c| c.uuid == Uuid::new_short(UUID_REPORT)) {
        // The Report Reference descriptor: first handle after the value
        // that isn't the CCCD. Value: [report ID][report type].
        let Some(reference) = (c.handle + 1..=c.end_handle).find(|&h| Some(h) != c.cccd_handle) else { continue };
        let mut value = [0u8; 2];
        if !matches!(client.read_handle(reference, &mut value).await, Ok(2)) {
            continue;
        }
        reports.push(ReportChar { handle: c.handle, cccd: c.cccd_handle, reference, id: value[0], kind: value[1] });
    }
    Ok((buf[..len].to_vec(), reports))
}

/// HID service: Report Map layout, the keyboard input report and its LED
/// output report; the notification switches (CCCDs) of its other input
/// reports.
async fn discover(client: &GattClient<'_, Ctrl, Pool, 8>) -> Result<(Found, Vec<u16>), String> {
    let (map, reports) = hid_reports(client, KEYBOARD).await?;
    let report: KeyboardReport = find_keyboard_report(&map).ok_or_else(|| String::from("no keyboard input report in the Report Map"))?;
    let mut input: Option<(u16, u16, u16)> = None;
    let mut others = Vec::new();
    let mut output = None;
    for r in &reports {
        let same_id = report.report_id.is_none_or(|id| id == r.id);
        match (r.kind, r.cccd) {
            (REPORT_TYPE_INPUT, Some(cccd)) if same_id && input.is_none() => input = Some((r.handle, cccd, r.reference)),
            (REPORT_TYPE_INPUT, Some(cccd)) => others.push(cccd),
            (REPORT_TYPE_OUTPUT, _) if same_id && output.is_none() => output = Some(r.handle),
            _ => {}
        }
    }
    let (input, cccd, reference) =
        input.ok_or_else(|| String::from("no notifying Report characteristic for the keyboard input report"))?;
    Ok((Found { cccd, output, reference, layout: Layout { input, report }, verified: true }, others))
}

/// HID service: the mouse input report and its notification switch.
async fn discover_mouse(client: &GattClient<'_, Ctrl, Pool, 8>) -> Result<MouseFound, String> {
    let (map, reports) = hid_reports(client, MOUSE).await?;
    let report = find_mouse_report(&map).ok_or_else(|| String::from("no mouse input report in the Report Map"))?;
    let (input, cccd) = reports
        .iter()
        .filter(|r| r.kind == REPORT_TYPE_INPUT && report.report_id.is_none_or(|id| id == r.id))
        .find_map(|r| Some((r.handle, r.cccd?)))
        .ok_or_else(|| String::from("no notifying Report characteristic for the mouse input report"))?;
    Ok(MouseFound { cccd, layout: MouseLayout { input, report } })
}
