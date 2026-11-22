//! Where the keyboard's bond comes from (stage 3 of the security
//! hardening; README, Security). No plaintext link key stays on the FAT
//! ESP, and only bonds this build was made for count.
//!
//! - **Trust:** a bond counts only if its digest (`ExportedBond::digest`)
//!   is one this build pins (`TRUSTED_BONDS`, from `BT_KB_BOND_DIGESTS`). A
//!   bond file someone dropped on the ESP for another device is ignored.
//! - **Import:** a trusted `*.bond` file next to the driver (from
//!   `board-install.sh`) is copied into the variable `BtKbBond`. The
//!   variable has no RUNTIME_ACCESS, so the OS can neither read nor write
//!   it; only pre-boot code can. Once it reads back right, the file is
//!   overwritten and deleted from the ESP (a plain delete would leave the
//!   key in the FAT's free clusters).
//! - **Later boots** read `BtKbBond`, and check it against the build again.
//! - **Re-pairing:** export the new bond, rebuild (the build then trusts
//!   it), reinstall. The driver imports the new file over the old bond.
//! - **Forgetting:** `bt-kb-dxe.forget` next to the driver
//!   (`board-install.sh --remove`) makes it delete `BtKbBond` and the
//!   marker, and not start. The OS can't delete a boot-services-only
//!   variable; a UEFI shell can (`dmpstore -d BtKbBond -guid ...`).
//! - **With a TPM** (stage 4, `crate::sealed`): an unsealed bond comes
//!   first. `BtKbBond` stays as the fallback for boots where unsealing
//!   fails, unless the seal says `fallback=no`: then a trusted `.bond`
//!   file is deleted without importing it, and `BtKbBond` is deleted too,
//!   so the key is nowhere but in the sealed object.
//! - **Paired in firmware** (the `pairing` feature, `crate::pair`): a bond
//!   the driver made itself can't be pinned by the build. It is kept in a
//!   variable of its own, `BtKbPaired`, boot-services only like
//!   `BtKbBond`, and a build with the feature trusts what it finds there:
//!   only code that ran before the OS can have written it. That rests on
//!   Secure Boot (nothing unsigned runs before the OS) and on the
//!   firmware's flash being write-protected, where a pinned bond rests on
//!   the signed driver alone. A build without the feature never looks at
//!   it. `bt-kb-dxe.pair` next to the driver asks for a new pairing at
//!   the next boot; a bond installed from the OS afterwards replaces a
//!   paired one.
//! - **A mouse** has the same, in variables of its own: `BtKbMouseBond`
//!   (from a `*.bond` file with `kind=mouse`, pinned as a mouse's) and
//!   `BtKbMousePaired`; `bt-kb-dxe.pairmouse` asks for a mouse pairing. Its
//!   bond isn't sealed to the TPM.

use alloc::string::String;

use log::{error, info, warn};
use uefi::runtime::{self, VariableAttributes};
use uefi::{cstr16, CStr16};
use uefi_bt::app;
use uefi_bt::bond::{wipe_bytes, ExportedBond, RECORD_LEN};

use crate::dlog::VENDOR;

const NAME: &CStr16 = cstr16!("BtKbBond");
/// The bond of a pairing done in firmware.
const PAIRED: &CStr16 = cstr16!("BtKbPaired");
const MOUSE_NAME: &CStr16 = cstr16!("BtKbMouseBond");
const MOUSE_PAIRED: &CStr16 = cstr16!("BtKbMousePaired");
pub const MARKER: &str = "bt-kb-dxe.forget";
/// Asks for a new pairing in firmware at this boot (once).
#[cfg(feature = "pairing")]
pub const PAIR_MARKER: &str = "bt-kb-dxe.pair";
/// ... and for a mouse pairing.
#[cfg(feature = "pairing")]
pub const MOUSE_PAIR_MARKER: &str = "bt-kb-dxe.pairmouse";

/// Where this boot's bond came from, for the log and the boot record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Imported from a file on the ESP, which is gone now.
    Imported,
    /// From a file on the ESP that couldn't be imported (it stays).
    File,
    /// From the boot-services-only variable.
    Stored,
    /// Unsealed from the TPM (stage 4).
    Unsealed,
    /// Made by pairing in firmware at an earlier boot.
    #[cfg(feature = "pairing")]
    Paired,
}

impl Source {
    pub fn text(self) -> &'static str {
        match self {
            Self::Imported => "imported from the ESP",
            Self::File => "from the ESP (not imported)",
            Self::Stored => "stored",
            Self::Unsealed => "unsealed from the TPM",
            #[cfg(feature = "pairing")]
            Self::Paired => "paired in firmware",
        }
    }
}

fn attributes() -> VariableAttributes {
    // No RUNTIME_ACCESS: hidden from the OS.
    VariableAttributes::NON_VOLATILE | VariableAttributes::BOOTSERVICE_ACCESS
}

fn trusted(bond: &ExportedBond, pins: &[[u8; 32]]) -> bool {
    pins.contains(&bond.digest())
}

fn read_stored() -> Option<ExportedBond> {
    read_variable(NAME, false)
}

/// `mouse`: the variable is a mouse's (a record doesn't say).
fn read_variable(name: &CStr16, mouse: bool) -> Option<ExportedBond> {
    let mut buf = [0u8; RECORD_LEN + 1];
    let bond = runtime::get_variable(name, &VENDOR, &mut buf).ok().and_then(|(data, attrs)| {
        // A variable someone made with other attributes isn't ours.
        (attrs == attributes()).then(|| ExportedBond::from_record(data).ok()).flatten()
    });
    wipe_bytes(&mut buf);
    bond.map(|mut bond| {
        bond.mouse = mouse;
        bond
    })
}

/// Copy the bond into its variable; `true` once it reads back right.
fn store(bond: &ExportedBond) -> bool {
    store_variable(if bond.mouse { MOUSE_NAME } else { NAME }, bond)
}

fn store_variable(name: &CStr16, bond: &ExportedBond) -> bool {
    let mut record = bond.record();
    let written = runtime::set_variable(name, &VENDOR, attributes(), &record);
    let mut back = [0u8; RECORD_LEN + 1];
    let same = written.is_ok()
        && matches!(runtime::get_variable(name, &VENDOR, &mut back), Ok((data, attrs)) if data == record && attrs == attributes());
    wipe_bytes(&mut record);
    wipe_bytes(&mut back);
    if let Err(e) = written {
        error!("storing the bond failed: {:?}", e.status());
    }
    same
}

/// The `bt-kb-dxe.forget` marker: delete the stored bond and the marker.
fn forget() {
    match runtime::delete_variable(NAME, &VENDOR) {
        Ok(()) => info!("stored bond deleted, as asked by {MARKER}"),
        Err(e) if e.status() == uefi::Status::NOT_FOUND => info!("{MARKER}: there was no stored bond"),
        Err(e) => error!("deleting the stored bond failed: {:?}", e.status()),
    }
    forget_paired("as asked");
    for name in [MOUSE_NAME, MOUSE_PAIRED] {
        delete(name, "the mouse's bond", "as asked");
    }
    if let Err(e) = app::delete_file(MARKER) {
        warn!("deleting {MARKER} failed: {e}");
    }
}

/// The bond of a pairing done in firmware, if there is one. Only a build
/// with the `pairing` feature asks.
#[cfg(feature = "pairing")]
pub fn paired() -> Option<ExportedBond> {
    read_variable(PAIRED, false)
}

/// Keep the bond of a pairing done at this boot (a keyboard's or a
/// mouse's); `true` once it reads back right.
#[cfg(feature = "pairing")]
pub fn store_paired(bond: &ExportedBond) -> bool {
    store_variable(if bond.mouse { MOUSE_PAIRED } else { PAIRED }, bond)
}

fn forget_paired(why: &str) {
    delete(PAIRED, "the bond paired in firmware", why);
}

fn delete(name: &CStr16, what: &str, why: &str) {
    match runtime::delete_variable(name, &VENDOR) {
        Ok(()) => info!("{what} ({name}) was deleted, {why}"),
        Err(e) if e.status() == uefi::Status::NOT_FOUND => {}
        Err(e) => error!("deleting {what} ({name}) failed: {:?}", e.status()),
    }
}

/// `marker` next to the driver (`PAIR_MARKER`, `MOUSE_PAIR_MARKER`): a
/// new pairing is asked for. The marker is deleted, so it asks once.
#[cfg(feature = "pairing")]
pub fn pairing_requested(marker: &str) -> bool {
    if app::read_file(marker).is_err() {
        return false;
    }
    if let Err(e) = app::delete_file(marker) {
        warn!("deleting {marker} failed ({e}): it will ask for a pairing again at the next boot");
    }
    true
}

/// The mouse's bond, if it has one: from a trusted `*.bond` file with
/// `kind=mouse` (imported into `BtKbMouseBond`), else paired in firmware,
/// else stored. As the keyboard's, but never sealed.
pub fn load_mouse(pins: &[[u8; 32]]) -> Option<(ExportedBond, Source)> {
    if let Some(found) = import_files(pins, true, true) {
        delete(MOUSE_PAIRED, "the mouse's bond paired in firmware", "replaced by the bond just installed");
        return Some(found);
    }
    #[cfg(feature = "pairing")]
    if let Some(bond) = read_variable(MOUSE_PAIRED, true) {
        return Some((bond, Source::Paired));
    }
    match read_variable(MOUSE_NAME, true) {
        Some(bond) if trusted(&bond, pins) => Some((bond, Source::Stored)),
        Some(mut bond) => {
            bond.wipe();
            warn!("the stored mouse bond isn't one this driver was built for (re-paired? install the new bond): no mouse");
            None
        }
        None => None,
    }
}

/// Delete `BtKbBond`, and a bond paired in firmware before the seal was
/// made: the seal allows no copy outside the TPM.
fn drop_stored() {
    match runtime::delete_variable(NAME, &VENDOR) {
        Ok(()) => info!("the boot-services copy of the bond was deleted: the seal allows none (fallback=no)"),
        Err(e) if e.status() == uefi::Status::NOT_FOUND => {}
        Err(e) => error!("deleting the boot-services copy of the bond failed: {:?}", e.status()),
    }
    forget_paired("since the seal allows no copy outside the TPM (fallback=no)");
}

/// This boot's bond. `unsealed`: the bond unsealed from the TPM, if any;
/// `keep_copy`: false if a seal said `fallback=no`, so there must be no
/// copy outside the TPM, even when unsealing failed.
pub fn load(pins: &[[u8; 32]], unsealed: Option<ExportedBond>, keep_copy: bool) -> Result<(ExportedBond, Source), String> {
    if app::read_file(MARKER).is_ok() {
        drop(unsealed);
        forget();
        return Err(alloc::format!("the bond was forgotten as asked ({MARKER}); not starting"));
    }
    if pins.is_empty() {
        return Err(String::from(
            "this build trusts no bond: build it with BT_KB_BOND_DIGESTS (scripts/build-rust.sh does that from qemu/keys/*.bond)",
        ));
    }
    let imported = import_files(pins, keep_copy, false);
    if !keep_copy {
        drop_stored();
    }
    if let Some(bond) = unsealed {
        drop(imported);
        return Ok((bond, Source::Unsealed));
    }
    if !keep_copy {
        return Err(String::from(
            "the sealed bond couldn't be used, and the seal allows no other copy (fallback=no): reseal from the OS (sudo scripts/tpm-seal.sh)",
        ));
    }
    if let Some(found) = imported {
        // Newer than anything paired in firmware before it.
        forget_paired("replaced by the bond just installed");
        return Ok(found);
    }
    match read_stored() {
        Some(bond) if trusted(&bond, pins) => Ok((bond, Source::Stored)),
        Some(mut bond) => {
            bond.wipe();
            Err(String::from(
                "the stored bond isn't one this driver was built for (re-paired? install the new bond: sudo scripts/board-install.sh)",
            ))
        }
        None => Err(String::from("no bond: no trusted *.bond file next to the driver, and none stored (sudo scripts/board-install.sh)")),
    }
}

/// A trusted `*.bond` file next to the driver, a mouse's (`mouse`) or a
/// keyboard's: imported into its variable and deleted (`store`), or with
/// `store` false only deleted. Files of the other kind are left alone.
fn import_files(pins: &[[u8; 32]], store_it: bool, mouse: bool) -> Option<(ExportedBond, Source)> {
    if pins.is_empty() {
        return None;
    }
    for name in app::files_with_suffix(".bond").unwrap_or_default() {
        let mut data = match app::read_file(&name) {
            Ok(data) => data,
            Err(e) => {
                warn!("{e}: couldn't read it");
                continue;
            }
        };
        let parsed = core::str::from_utf8(&data).ok().map(ExportedBond::parse);
        wipe_bytes(&mut data);
        let mut bond = match parsed {
            Some(Ok(bond)) => bond,
            _ => {
                warn!("{name} isn't a bond file; ignoring it");
                continue;
            }
        };
        if bond.mouse != mouse {
            bond.wipe();
            continue;
        }
        if !trusted(&bond, pins) {
            error!("{name} is a bond this driver wasn't built for (another device, or re-paired without a rebuild): ignoring it");
            bond.wipe();
            continue;
        }
        if !store_it {
            bond.wipe();
            match app::wipe_and_delete_file(&name) {
                Ok(()) => info!("{name} overwritten and deleted without importing it: the bond is sealed to the TPM, and the seal allows no copy"),
                Err(e) => error!("deleting {name} failed ({e}): the link key is still on the ESP"),
            }
            continue;
        }
        if !store(&bond) {
            error!("the bond couldn't be stored in NVRAM: using {name}, which stays on the ESP");
            return Some((bond, Source::File));
        }
        match app::wipe_and_delete_file(&name) {
            Ok(()) => info!("bond imported into a variable the OS can't read; {name} overwritten and deleted from the ESP"),
            Err(e) => error!("bond imported, but wiping {name} failed ({e}): the link key may still be on the ESP"),
        }
        return Some((bond, Source::Imported));
    }
    None
}
