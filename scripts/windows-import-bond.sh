#!/usr/bin/env bash
# Take over the keyboard's bond from Windows. After a pairing there, Linux
# and bt-kb-dxe need Windows' key, not one of their own: the keyboard keeps
# one key per host, and the three are one host (one controller). In
# Windows, scripts/windows-export-bond.ps1 left the key on the ESP as
# \EFI\btkb\windows.handoff, encrypted to the hand-off key the installed
# driver was built with. This, run as yourself (it asks for sudo where it
# needs root):
#
#   1. opens it with /etc/bt-kb/handoff.key;
#   2. gives it to BlueZ (bond-handoff.py import), with the name and
#      settings BlueZ had for the keyboard's old address (this keyboard
#      takes a new address at every pairing), and restarts
#      bluetooth.service: the keyboard types in Linux;
#   3. writes it to qemu/keys/<address>.bond (yours, mode 600), as
#      export-bond.sh would have. Keyboard bonds there from before died
#      with the pairing in Windows: they become *.bond.replaced, so the
#      build stops pinning them;
#   4. overwrites and deletes the file on the ESP, and deletes the
#      non-volatile BtKbHandOff variable that windows-export-bond.ps1
#      -Variable leaves (bt-kb-handoff.service imported it at boot);
#   5. builds the driver again with the features of the last build
#      (scripts/build-rust.sh), which pins the new bond, and installs it
#      (scripts/board-install.sh): at the next boot the driver imports the
#      bond, and the keyboard types in the firmware too.
#
#   scripts/windows-import-bond.sh [--no-install]
#
# --no-install: steps 1 to 4; build and install yourself.
# HANDOFF_KEY: the private hand-off key (default /etc/bt-kb/handoff.key).
# DB_KEY, DB_CERT: passed on to board-install.sh (a db key kept off this
# machine; see there). BT_KB_FEATURES: overrides the last build's features.
# ESP_DIR, BLUEZ_DIR, EFIVARS and SUDO= (run nothing through sudo): for
# tests only.
#
# Only the keyboard: a mouse paired in Windows isn't handled.
set -euo pipefail
. "$(dirname "$0")/common.sh"
umask 077

esp="${ESP_DIR:-/boot}"
staged="$esp/EFI/btkb/windows.handoff"
key="${HANDOFF_KEY:-/etc/bt-kb/handoff.key}"
bluez="${BLUEZ_DIR:-/var/lib/bluetooth}"
keys="$ROOT/qemu/keys"
sudo_="${SUDO-sudo}"

install=1
for arg in "$@"; do
  case "$arg" in
    --no-install) install="" ;;
    *) echo "usage: $0 [--no-install]" >&2; exit 2 ;;
  esac
done
if [ "$(id -u)" -eq 0 ] && [ -n "$sudo_" ]; then
  echo "Run it as yourself, not with sudo: the bond file and the build are yours. It asks for sudo itself." >&2
  exit 1
fi

# With SUDO= (tests) the command runs as it is.
as_root () { $sudo_ "$@"; }

if ! as_root test -e "$staged"; then
  echo "No $staged: run scripts/windows-export-bond.ps1 in Windows first (from an elevated PowerShell)." >&2
  exit 1
fi
if ! as_root test -r "$key"; then
  echo "No hand-off key at $key, which the file on the ESP is encrypted to (HANDOFF_KEY=... for another path)." >&2
  exit 1
fi

# 1. Opened into a file of ours, which becomes the bond file in step 3.
install -d -m 700 "$keys"
new="$keys/.windows.bond.new"
trap 'as_root rm -f -- "$new"' EXIT
as_root python3 -I "$ROOT/scripts/bond-handoff.py" open "$key" --var "$staged" --out "$new" >/dev/null
as_root chown "$(id -u):$(id -g)" "$new"
peer="$(sed -n 's/^peer=//p' "$new")"
adapter="$(sed -n 's/^adapter=//p' "$new")"
if ! [[ "$peer" =~ ^([0-9A-F]{2}:){5}[0-9A-F]{2}$ && "$adapter" =~ ^([0-9A-F]{2}:){5}[0-9A-F]{2}$ ]]; then
  echo "$staged didn't open into a bond." >&2
  exit 1
fi
echo "Windows' bond for the keyboard at $peer, on controller $adapter"
echo "  digest $(python3 -I "$ROOT/scripts/bond-digest.py" "$new") (windows-export-bond.ps1 printed the same)"

# The keyboard's bonds from before the pairing in Windows.
old=()
like=""
for f in "$keys"/*.bond; do
  [ -f "$f" ] || continue
  grep -qx 'kind=mouse' "$f" && continue
  old_peer="$(sed -n 's/^peer=//p' "$f")"
  [ "$old_peer" = "$peer" ] && continue
  old+=("$f")
  [ -n "$like" ] || like="$old_peer"
done

# 2. BlueZ, before anything else changes: if this fails, rerun it.
like_args=()
if [ -n "$like" ] && as_root test -e "$bluez/$adapter/$like/info"; then
  like_args=(--like "$like")
fi
as_root python3 -I "$ROOT/scripts/bond-handoff.py" import "$key" --var "$staged" --bluez "$bluez" ${like_args[@]+"${like_args[@]}"}
if [ -z "${BLUEZ_DIR:-}" ]; then
  as_root systemctl restart bluetooth.service
  echo "bluetooth.service restarted: press a key on the keyboard, and it connects."
fi

# 3. The bond file, for the build and board-install.sh.
for f in ${old[@]+"${old[@]}"}; do
  mv -- "$f" "$f.replaced"
  echo "${f##*/} (the keyboard's bond before the pairing in Windows): now ${f##*/}.replaced, which the build ignores"
done
out="$keys/$(tr -d ':' <<<"$peer").bond"
{
  echo "# Windows' bond for $peer, taken over $(date -Iseconds) from \\EFI\\btkb\\windows.handoff"
  cat "$new"
} > "$out"
chmod 600 "$out"
echo "Wrote $out"

# 4. Nothing of it stays on the ESP.
as_root shred -u -n 1 -z "$staged"
echo "Overwrote and deleted $staged"
# The copy windows-export-bond.ps1 -Variable put in BtKbHandOff. The
# driver's own hand-off is volatile (no NON_VOLATILE bit in the attributes
# efivarfs shows first): that one stays. A non-volatile one would keep the
# driver from handing over a bond it pairs.
efivar="${EFIVARS:-/sys/firmware/efi/efivars}/BtKbHandOff-5223227b-ac96-454e-9bca-f15199748a3c"
if as_root test -e "$efivar"; then
  attributes="$(as_root od -An -tu1 -N1 "$efivar" | tr -d ' ')"
  if [ $((attributes & 1)) -eq 1 ]; then
    # efivarfs makes variables it doesn't know immutable.
    as_root chattr -i "$efivar" 2>/dev/null || true
    as_root rm -f -- "$efivar"
    echo "Deleted the BtKbHandOff variable windows-export-bond.ps1 -Variable left"
  fi
fi

if [ -n "$like" ]; then
  echo "BlueZ still has the keyboard's old address, $like: bluetoothctl remove $like"
fi
if [ -z "$install" ]; then
  echo "Next: scripts/build-rust.sh, then sudo scripts/board-install.sh"
  exit 0
fi

# 5. A driver that trusts the bond.
features="${BT_KB_FEATURES-$(paste -sd, "$RUST_EFI_DIR/bt-kb-dxe.features" 2>/dev/null || true)}"
echo
echo "Building the driver (features: ${features:-none}, as the last build)"
BT_KB_FEATURES="$features" "$ROOT/scripts/build-rust.sh"
env_args=()
for v in DB_KEY DB_CERT HANDOFF_KEY; do
  [ -n "${!v:-}" ] && env_args+=("$v=${!v}")
done
echo
echo "Installing it"
as_root env ${env_args[@]+"${env_args[@]}"} "$ROOT/scripts/board-install.sh"
echo
echo "At the next boot the driver imports the bond; then the keyboard types in the firmware too."
echo "Check afterwards, in Linux: scripts/board-log.sh"
