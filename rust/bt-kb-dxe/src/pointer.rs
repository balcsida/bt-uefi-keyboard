//! Simple Pointer for the Bluetooth mouse, as EDK2's UsbMouseDxe offers
//! one: the driver's timer adds up what the mouse reports, GetState takes
//! it (movement since the last call, the buttons as they are), and
//! WaitForInput is signalled while there is something to take. EDK2's
//! ConSplitter merges every handle with the protocol into the console's own
//! pointer; it needs no tag as keyboards do.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::NonNull;

use uefi::boot::{self, EventType, ScopedProtocol, Tpl};
use uefi::proto::usb::io::UsbIo;
use uefi::{Event, Handle, Status};
use uefi_bt::hid::Pointing;
use uefi_raw::protocol::console::{SimplePointerMode, SimplePointerProtocol, SimplePointerState};
use uefi_raw::protocol::device_path::DevicePathProtocol;
use uefi_raw::Boolean;

use crate::cell::TplCell;

pub struct Pointer {
    dx: i32,
    dy: i32,
    dz: i32,
    left: bool,
    right: bool,
    /// Pressed since GetState last returned: a click between two calls
    /// shows as pressed once, and released at the next call.
    clicked: (bool, bool),
    /// Something GetState hasn't returned yet.
    changed: bool,
}

pub static POINTER: TplCell<Pointer> =
    TplCell::new(Tpl::NOTIFY, Pointer { dx: 0, dy: 0, dz: 0, left: false, right: false, clicked: (false, false), changed: false });

impl Pointer {
    /// One report from the mouse.
    pub fn add(&mut self, p: &Pointing) {
        // (A report that says nothing new isn't "input".)
        let (left, right) = (p.buttons & 1 != 0, p.buttons & 2 != 0);
        if p.dx == 0 && p.dy == 0 && p.wheel == 0 && left == self.left && right == self.right {
            return;
        }
        self.dx = self.dx.saturating_add(p.dx);
        self.dy = self.dy.saturating_add(p.dy);
        self.dz = self.dz.saturating_add(p.wheel);
        (self.left, self.right) = (left, right);
        self.clicked = (self.clicked.0 || left, self.clicked.1 || right);
        self.changed = true;
    }

    /// The mouse went away: its buttons are up.
    pub fn release(&mut self) {
        if self.left || self.right {
            (self.left, self.right) = (false, false);
            self.changed = true;
        }
    }

    fn take(&mut self) -> Option<SimplePointerState> {
        if !self.changed {
            return None;
        }
        let state = SimplePointerState {
            relative_movement_x: self.dx,
            relative_movement_y: self.dy,
            relative_movement_z: self.dz,
            left_button: Boolean::from(self.left || self.clicked.0),
            right_button: Boolean::from(self.right || self.clicked.1),
        };
        // A click that is over already: its release is the next state.
        self.changed = (self.clicked.0 && !self.left) || (self.clicked.1 && !self.right);
        self.clicked = (false, false);
        (self.dx, self.dy, self.dz) = (0, 0, 0);
        Some(state)
    }
}

unsafe extern "efiapi" fn reset(_this: *mut SimplePointerProtocol, _extended: Boolean) -> Status {
    POINTER.with(|p| {
        (p.dx, p.dy, p.dz, p.clicked, p.changed) = (0, 0, 0, (false, false), false);
    });
    Status::SUCCESS
}

unsafe extern "efiapi" fn get_state(_this: *mut SimplePointerProtocol, state: *mut SimplePointerState) -> Status {
    if state.is_null() {
        return Status::INVALID_PARAMETER;
    }
    match POINTER.with(Pointer::take) {
        // SAFETY: the caller's buffer, checked non-null.
        Some(s) => unsafe {
            state.write(s);
            Status::SUCCESS
        },
        None => Status::NOT_READY,
    }
}

unsafe extern "efiapi" fn wait_for_input(event: Event, _context: Option<NonNull<c_void>>) {
    if POINTER.with(|p| p.changed) {
        let _ = boot::signal_event(&event);
    }
}

/// A pointer device handle: device path and Simple Pointer.
pub struct PointerChild {
    pub handle: Handle,
    path: &'static [u8],
    protocol: &'static mut SimplePointerProtocol,
    event: Option<Event>,
    /// The USB interface opened BY_CHILD_CONTROLLER, if there is a parent.
    pub parent: Option<ScopedProtocol<UsbIo>>,
}

impl PointerChild {
    pub fn install(path: Vec<u8>) -> uefi::Result<PointerChild> {
        // SAFETY: a notify function with the right signature, no context.
        let event = unsafe { boot::create_event(EventType::NOTIFY_WAIT, Tpl::NOTIFY, Some(wait_for_input), None)? };
        // UsbMouseDxe's resolution; both buttons; the wheel as Z.
        let mode: &'static SimplePointerMode = Box::leak(Box::new(SimplePointerMode {
            resolution_x: 8,
            resolution_y: 8,
            resolution_z: 8,
            left_button: Boolean::TRUE,
            right_button: Boolean::TRUE,
        }));
        let protocol = Box::leak(Box::new(SimplePointerProtocol { reset, get_state, wait_for_input: event.as_ptr(), mode }));
        let path: &'static [u8] = Box::leak(path.into_boxed_slice());
        // SAFETY: the interfaces are leaked, so they stay valid while installed.
        let handle = unsafe { boot::install_protocol_interface(None, &DevicePathProtocol::GUID, path.as_ptr().cast())? };
        let mut child = PointerChild { handle, path, protocol, event: Some(event), parent: None };
        // SAFETY: as above.
        let installed = unsafe {
            boot::install_protocol_interface(
                Some(handle),
                &SimplePointerProtocol::GUID,
                (child.protocol as *const SimplePointerProtocol).cast(),
            )
        };
        if let Err(e) = installed {
            child.uninstall();
            return Err(e);
        }
        Ok(child)
    }

    /// Uninstall everything (the firmware disconnects ConSplitter first).
    pub fn uninstall(&mut self) {
        self.parent = None;
        // SAFETY: the interfaces that were installed; failures (not
        // installed) are harmless.
        unsafe {
            let _ = boot::uninstall_protocol_interface(
                self.handle,
                &SimplePointerProtocol::GUID,
                (self.protocol as *const SimplePointerProtocol).cast(),
            );
            let _ = boot::uninstall_protocol_interface(self.handle, &DevicePathProtocol::GUID, self.path.as_ptr().cast());
        }
        if let Some(event) = self.event.take() {
            let _ = boot::close_event(event);
        }
    }
}
