<#
.SYNOPSIS
Hand the Bluetooth keyboard's bond from Windows to Linux and bt-kb-dxe.

.DESCRIPTION
The keyboard keeps one key per host, and Windows, Linux and the firmware
are one host (one controller). After a pairing in Windows, Linux and the
driver need Windows' key, and must not pair again: that would cost Windows
its bond.

Windows keeps the key in HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\
Parameters\Keys\<adapter>\<device>, which only SYSTEM can read. From an
elevated PowerShell, this script reads it with the backup privilege: no
ACL is changed, and nothing is written to the registry. It writes the bond
to the ESP as \EFI\btkb\windows.handoff, in the format of the driver's
BtKbHandOff variable: the 42-byte bond record (rust/uefi-bt/src/bond.rs),
encrypted to the hand-off key that the installed driver was built with
(rust/uefi-bt/src/handoff.rs). The key is found in \EFI\btkb\bt-kb-dxe.efi;
-HandOffKey gives it instead (the contents of private/handoff.pub). Only the
private half, /etc/bt-kb/handoff.key in Linux, opens the file. The key is
never shown, and never written anywhere in plaintext.

Then, in Linux: scripts/windows-import-bond.sh gives the bond to BlueZ and
builds and installs a driver that trusts it.

-Variable also puts the same hand-off into the UEFI variable BtKbHandOff,
non-volatile, where the driver's own goes. At the next Linux boot
bt-kb-handoff.service (scripts/systemd/) imports it into BlueZ before
bluetoothd starts, so the keyboard types in Linux from the first boot, and
windows-import-bond.sh can be run with it. That script deletes the
variable: until then, a driver that paired in firmware can't hand its own
bond over (a volatile variable can't replace a non-volatile one).

    .\scripts\windows-export-bond.ps1 -List      (elevated) the LE bonds Windows has, the
                                                 installed driver's hand-off key, the
                                                 driver's last boot record; no key shown
    .\scripts\windows-export-bond.ps1 [-Address C0:00:00:00:00:01] [-HandOffKey HEX] [-Variable] [-DryRun]
                                                 (elevated) the export. -Address: which
                                                 device, if Windows has more than one LE bond
    .\scripts\windows-export-bond.ps1 -SelfTest  the format against the driver's known
                                                 answers; needs no elevation

PowerShell 7.4 or later (pwsh): the key agreement is .NET 8's.
#>
#Requires -Version 7.4
[CmdletBinding()]
param(
    [string]$Address,
    [string]$HandOffKey,
    [switch]$List,
    [switch]$Variable,
    [switch]$DryRun,
    [switch]$SelfTest,
    # Also write what is printed to this file (an elevated window closes when done).
    [string]$Report
)

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

$KeysPath = 'SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys'
$EspType = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
$Vendor = '{5223227b-ac96-454e-9bca-f15199748a3c}'
$Staged = 'EFI\btkb\windows.handoff'
$Driver = 'EFI\btkb\bt-kb-dxe.efi'

if (-not ('BtKbWin.HandOff' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BtKbWin
{
    public static class Privileges
    {
        [StructLayout(LayoutKind.Sequential)]
        struct LUID { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attributes; }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint length, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        /// Enables a privilege the process token holds (an elevated
        /// administrator's holds SeBackupPrivilege and
        /// SeSystemEnvironmentPrivilege, disabled).
        public static void Enable(string name)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28 /* ADJUST_PRIVILEGES | QUERY */, out token))
                throw new Win32Exception();
            try
            {
                LUID luid;
                if (!LookupPrivilegeValueW(null, name, out luid))
                    throw new Win32Exception();
                var state = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attributes = 2 /* ENABLED */ };
                if (!AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero))
                    throw new Win32Exception();
                if (Marshal.GetLastWin32Error() == 1300 /* ERROR_NOT_ALL_ASSIGNED */)
                    throw new InvalidOperationException(name + " isn't held: run this from an elevated PowerShell");
            }
            finally
            {
                CloseHandle(token);
            }
        }
    }

    /// A key under HKLM opened for reading with the backup privilege, which
    /// passes the key's ACL. Read-only: SeRestorePrivilege is never enabled.
    public sealed class BackupKey : IDisposable
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegOpenKeyExW(IntPtr key, string subKey, uint options, int sam, out IntPtr result);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegCreateKeyExW(IntPtr key, string subKey, uint reserved, string cls, uint options, int sam, IntPtr security, out IntPtr result, out uint disposition);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegEnumKeyExW(IntPtr key, uint index, StringBuilder name, ref uint nameLength, IntPtr reserved, IntPtr cls, IntPtr clsLength, IntPtr lastWrite);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegEnumValueW(IntPtr key, uint index, StringBuilder name, ref uint nameLength, IntPtr reserved, IntPtr type, IntPtr data, IntPtr dataLength);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegQueryValueExW(IntPtr key, string name, IntPtr reserved, out uint type, byte[] data, ref uint length);
        [DllImport("advapi32.dll")]
        static extern int RegCloseKey(IntPtr key);

        static readonly IntPtr HKLM = new IntPtr(unchecked((int)0x80000002));
        const uint REG_OPTION_BACKUP_RESTORE = 4;
        const int KEY_READ = 0x20019;
        IntPtr handle;

        BackupKey(IntPtr h) { handle = h; }

        /// null if there is no such key.
        public static BackupKey Open(string path)
        {
            IntPtr h;
            int rc = RegOpenKeyExW(HKLM, path, REG_OPTION_BACKUP_RESTORE, KEY_READ, out h);
            if (rc == 0) return new BackupKey(h);
            if (rc == 2) return null;
            if (rc == 5 /* ACCESS_DENIED: so the key exists */ || rc == 87)
            {
                // RegCreateKeyEx documents the backup option. The key exists,
                // so this opens it, and without SeRestorePrivilege it could
                // create nothing anyway.
                uint disposition;
                rc = RegCreateKeyExW(HKLM, path, 0, null, REG_OPTION_BACKUP_RESTORE, KEY_READ, IntPtr.Zero, out h, out disposition);
                if (rc == 0) return new BackupKey(h);
            }
            throw new Win32Exception(rc, "opening HKLM\\" + path);
        }

        public List<string> SubKeys()
        {
            var names = new List<string>();
            for (uint i = 0; ; i++)
            {
                var name = new StringBuilder(256);
                uint length = 256;
                int rc = RegEnumKeyExW(handle, i, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (rc == 259 /* NO_MORE_ITEMS */) return names;
                if (rc != 0) throw new Win32Exception(rc);
                names.Add(name.ToString());
            }
        }

        public List<string> ValueNames()
        {
            var names = new List<string>();
            for (uint i = 0; ; i++)
            {
                var name = new StringBuilder(16384);
                uint length = 16384;
                int rc = RegEnumValueW(handle, i, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (rc == 259) return names;
                if (rc != 0) throw new Win32Exception(rc);
                names.Add(name.ToString());
            }
        }

        /// The value's bytes, or null if it doesn't exist.
        public byte[] Value(string name)
        {
            uint type, length = 0;
            int rc = RegQueryValueExW(handle, name, IntPtr.Zero, out type, null, ref length);
            if (rc == 2) return null;
            if (rc != 0 && rc != 234 /* MORE_DATA */) throw new Win32Exception(rc);
            var data = new byte[length];
            rc = RegQueryValueExW(handle, name, IntPtr.Zero, out type, data, ref length);
            if (rc != 0) throw new Win32Exception(rc);
            Array.Resize(ref data, (int)length);
            return data;
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero) RegCloseKey(handle);
            handle = IntPtr.Zero;
        }
    }

    public static class Firmware
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetFirmwareEnvironmentVariableExW(string name, string guid, byte[] buffer, uint size, out uint attributes);

        /// A UEFI variable (needs SeSystemEnvironmentPrivilege), or null.
        public static byte[] Read(string name, string guid)
        {
            uint attributes;
            return Read(name, guid, out attributes);
        }

        public static byte[] Read(string name, string guid, out uint attributes)
        {
            attributes = 0;
            for (int size = 4096; size <= (1 << 22); size *= 4)
            {
                var buffer = new byte[size];
                uint n = GetFirmwareEnvironmentVariableExW(name, guid, buffer, (uint)size, out attributes);
                if (n > 0)
                {
                    Array.Resize(ref buffer, (int)n);
                    return buffer;
                }
                int e = Marshal.GetLastWin32Error();
                if (e == 203 /* ENVVAR_NOT_FOUND */) return null;
                if (e != 122 /* INSUFFICIENT_BUFFER */) throw new Win32Exception(e);
            }
            return null;
        }

        /// Writes a UEFI variable; no data deletes it.
        public static void Write(string name, string guid, byte[] data, uint attributes)
        {
            if (!SetFirmwareEnvironmentVariableExW(name, guid, data, data == null ? 0u : (uint)data.Length, attributes))
            {
                int e = Marshal.GetLastWin32Error();
                if (data == null && e == 203) return;
                throw new Win32Exception(e, "writing the UEFI variable " + name);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool SetFirmwareEnvironmentVariableExW(string name, string guid, byte[] value, uint size, uint attributes);
    }

    /// The bond record and its hand-off, as rust/uefi-bt/src/bond.rs and
    /// handoff.rs make them (scripts/bond-handoff.py opens it).
    public static class HandOff
    {
        public const int RecordLength = 42;
        public const int PointLength = 65;
        public static readonly byte[] Magic = Encoding.ASCII.GetBytes("BTKBHO1\0");
        static readonly byte[] Info = Encoding.ASCII.GetBytes("bt-kb-dxe hand-off v1");
        static readonly byte[] DigestDomain = Encoding.ASCII.GetBytes("bt-kb-dxe bond v1\0");

        static readonly BigInteger P = Big("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        static readonly BigInteger B = Big("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
        /// The curve's generator: a valid point, but nobody's hand-off key.
        public static readonly byte[] Generator = Hex(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

        static BigInteger Big(string hex)
        {
            return new BigInteger(Hex(hex), true, true);
        }

        public static byte[] Hex(string text)
        {
            text = text.Replace(" ", "").Replace("\n", "").Replace("\r", "");
            if (text.Length % 2 != 0) throw new FormatException("odd number of hex digits");
            var bytes = new byte[text.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(text.Substring(2 * i, 2), 16);
            return bytes;
        }

        public static string ToHex(byte[] bytes)
        {
            return Convert.ToHexString(bytes).ToLowerInvariant();
        }

        static byte[] Slice(byte[] data, int offset, int length)
        {
            var part = new byte[length];
            Buffer.BlockCopy(data, offset, part, 0, length);
            return part;
        }

        static byte[] Concat(params byte[][] parts)
        {
            int n = 0;
            foreach (var p in parts) n += p.Length;
            var all = new byte[n];
            n = 0;
            foreach (var p in parts)
            {
                Buffer.BlockCopy(p, 0, all, n, p.Length);
                n += p.Length;
            }
            return all;
        }

        /// Whether data[offset..offset+65] is an uncompressed point on P-256.
        public static bool OnCurve(byte[] data, int offset)
        {
            if (offset + PointLength > data.Length || data[offset] != 4) return false;
            var x = new BigInteger(new ReadOnlySpan<byte>(data, offset + 1, 32), true, true);
            var y = new BigInteger(new ReadOnlySpan<byte>(data, offset + 33, 32), true, true);
            if (x >= P || y >= P) return false;
            var right = (BigInteger.ModPow(x, 3, P) - 3 * x + B) % P;
            if (right < 0) right += P;
            return BigInteger.ModPow(y, 2, P) == right;
        }

        /// The P-256 points in an image (the driver's hand-off key is one,
        /// BT_KB_HANDOFF_KEY in bt-kb-dxe/build.rs), the generator left out.
        /// A random 65 bytes is a point with odds of about 2^-256.
        public static List<string> FindPoints(byte[] image)
        {
            var found = new List<string>();
            string generator = ToHex(Generator);
            for (int i = 0; i + PointLength <= image.Length; i++)
            {
                if (image[i] != 4 || !OnCurve(image, i)) continue;
                string point = ToHex(Slice(image, i, PointLength));
                if (point != generator && !found.Contains(point)) found.Add(point);
            }
            return found;
        }

        /// Version 1, peer (6, least significant first), peer is random,
        /// adapter (6), LTK (16, in the registry's order, which is BlueZ's
        /// and HCI's), key type, key size, EDIV (2), Rand (8).
        public static byte[] Record(ulong peer, bool peerRandom, ulong adapter, byte[] ltk, byte ltkType, byte encSize, ushort ediv, ulong rand)
        {
            if (ltk.Length != 16) throw new ArgumentException("the LTK isn't 16 bytes");
            if ((peer >> 48) != 0 || (adapter >> 48) != 0) throw new ArgumentException("not a 48-bit address");
            if (ltkType > 4 || encSize < 7 || encSize > 16) throw new ArgumentException("key type or size out of range");
            var record = new byte[RecordLength];
            record[0] = 1;
            Buffer.BlockCopy(BitConverter.GetBytes(peer), 0, record, 1, 6);
            record[7] = (byte)(peerRandom ? 1 : 0);
            Buffer.BlockCopy(BitConverter.GetBytes(adapter), 0, record, 8, 6);
            Buffer.BlockCopy(ltk, 0, record, 14, 16);
            record[30] = ltkType;
            record[31] = encSize;
            Buffer.BlockCopy(BitConverter.GetBytes(ediv), 0, record, 32, 2);
            Buffer.BlockCopy(BitConverter.GetBytes(rand), 0, record, 34, 8);
            return record;
        }

        /// What a driver build pins for this bond (scripts/bond-digest.py).
        public static string Digest(byte[] record)
        {
            return ToHex(SHA256.HashData(Concat(DigestDomain, record)));
        }

        /// The hand-off for a given shared secret (the x coordinate) and the
        /// two public keys it came from (handoff.rs, seal_with).
        public static byte[] SealWith(byte[] z, byte[] ephemeral, byte[] recipient, byte[] record)
        {
            if (z.Length != 32 || ephemeral.Length != PointLength || recipient.Length != PointLength || record.Length != RecordLength)
                throw new ArgumentException("wrong lengths");
            byte[] keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, z, RecordLength + 32, Concat(ephemeral, recipient), Info);
            byte[] macKey = Slice(keys, RecordLength, 32);
            try
            {
                var body = new byte[Magic.Length + PointLength + RecordLength];
                Buffer.BlockCopy(Magic, 0, body, 0, Magic.Length);
                Buffer.BlockCopy(ephemeral, 0, body, Magic.Length, PointLength);
                for (int i = 0; i < RecordLength; i++)
                    body[Magic.Length + PointLength + i] = (byte)(record[i] ^ keys[i]);
                return Concat(body, HMACSHA256.HashData(macKey, body));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keys);
                CryptographicOperations.ZeroMemory(macKey);
            }
        }

        static ECParameters PublicParameters(byte[] point)
        {
            var p = new ECParameters();
            p.Curve = ECCurve.NamedCurves.nistP256;
            p.Q = new ECPoint { X = Slice(point, 1, 32), Y = Slice(point, 33, 32) };
            return p;
        }

        /// The x coordinate of (our private key) x (their public key).
        public static byte[] Agree(byte[] privateKey, byte[] ourPoint, byte[] theirPoint)
        {
            var p = PublicParameters(ourPoint);
            p.D = privateKey;
            using (var ours = ECDiffieHellman.Create(p))
            using (var theirs = ECDiffieHellman.Create(PublicParameters(theirPoint)))
                return ours.DeriveRawSecretAgreement(theirs.PublicKey);
        }

        /// The hand-off of a record to the holder of the recipient's
        /// private key, with a new ephemeral key.
        public static byte[] Seal(byte[] record, byte[] recipient)
        {
            if (recipient.Length != PointLength || !OnCurve(recipient, 0))
                throw new ArgumentException("the hand-off key isn't an uncompressed P-256 point");
            using (var theirs = ECDiffieHellman.Create(PublicParameters(recipient)))
            using (var ours = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                var q = ours.ExportParameters(false).Q;
                byte[] ephemeral = Concat(new byte[] { 4 }, q.X, q.Y);
                byte[] z = ours.DeriveRawSecretAgreement(theirs.PublicKey);
                try
                {
                    return SealWith(z, ephemeral, recipient, record);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(z);
                }
            }
        }

        /// What the recipient does (for the self-test): the record, or null.
        public static byte[] Open(byte[] blob, byte[] privateKey, byte[] ourPoint)
        {
            if (blob.Length != Magic.Length + PointLength + RecordLength + 32) return null;
            for (int i = 0; i < Magic.Length; i++) if (blob[i] != Magic[i]) return null;
            byte[] ephemeral = Slice(blob, Magic.Length, PointLength);
            byte[] z = Agree(privateKey, ourPoint, ephemeral);
            byte[] keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, z, RecordLength + 32, Concat(ephemeral, ourPoint), Info);
            byte[] body = Slice(blob, 0, blob.Length - 32);
            byte[] tag = HMACSHA256.HashData(Slice(keys, RecordLength, 32), body);
            if (!CryptographicOperations.FixedTimeEquals(tag, Slice(blob, blob.Length - 32, 32))) return null;
            var record = new byte[RecordLength];
            for (int i = 0; i < RecordLength; i++)
                record[i] = (byte)(blob[Magic.Length + PointLength + i] ^ keys[i]);
            return record;
        }
    }
}
'@
}

$out = [System.Collections.Generic.List[string]]::new()
function Say([string]$Text = '') {
    Write-Host $Text
    $out.Add($Text)
}
function Save-Report {
    if ($Report) { Set-Content -LiteralPath $Report -Value $out -Encoding utf8 }
}

function Format-Address([UInt64]$Value) {
    $bytes = [BitConverter]::GetBytes($Value)[5..0]
    ($bytes | ForEach-Object { $_.ToString('X2') }) -join ':'
}

function ConvertFrom-Address([string]$Text) {
    $hex = $Text -replace '[:\-]', ''
    if ($hex -notmatch '^[0-9A-Fa-f]{12}$') { throw "not a Bluetooth address: $Text" }
    [Convert]::ToUInt64($hex, 16)
}

function Get-UInt([byte[]]$Data) {
    if ($null -eq $Data) { return $null }
    $padded = [byte[]]::new(8)
    [Array]::Copy($Data, $padded, [Math]::Min($Data.Length, 8))
    [BitConverter]::ToUInt64($padded, 0)
}

# ----- Self-test -----------------------------------------------------------

function Invoke-SelfTest {
    $H = [BtKbWin.HandOff]
    $check = {
        param($ok, $what)
        if (-not $ok) { throw "self-test failed: $what" }
    }
    # RFC 5869, test case 1.
    $okm = [System.Security.Cryptography.HKDF]::DeriveKey([System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [byte[]](@(0x0b) * 22), 42, $H::Hex('000102030405060708090a0b0c'), $H::Hex('f0f1f2f3f4f5f6f7f8f9'))
    & $check ($H::ToHex($okm) -eq '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865') 'HKDF'
    # The P-256 sample data of the Bluetooth Core Specification (Vol 3, Part
    # H, Appendix D), as in rust/uefi-bt/src/handoff.rs.
    $privateB = $H::Hex('55188b3d32f6bb9a900afcfbeed4e72a59cb9ac2f19d7cfb6b4fdd49f47fc5fd')
    $publicA = $H::Hex('0420b003d2f297be2c5e2c83a7e9f9a5b9eff49111acf4fddbcc0301480e359de6dc809c49652aeb6d63329abf5a52155c766345c28fed3024741c8ed01589d28b')
    $publicB = $H::Hex('041ea1f0f01faf1d9609592284f19e4c0047b58afd8615a69f559077b22faaa1904c55f33e429dad377356703a9ab85160472d1130e28e36765f89aff915b1214a')
    $dhkey = 'ec0234a357c8ad05341010a60a397d9b99796b13b4f866f1868d34f373bfa698'
    & $check ($H::ToHex($H::Agree($privateB, $publicB, $publicA)) -eq $dhkey) 'ECDH against the specification'
    # The driver's known answer (the_format_has_a_known_answer).
    $record = [byte[]](1..42)
    $blob = $H::SealWith($H::Hex($dhkey), $publicA, $publicB, $record)
    $digest = $H::ToHex([System.Security.Cryptography.SHA256]::HashData($blob))
    & $check ($digest -eq 'bf6b4e520b534255ee915cb6399e63f21226e20ddfed4e65e712e3debc0e73c2') 'the hand-off known answer'
    Say "known answer: $digest"
    # A round trip with a new ephemeral key, and changed bytes refused.
    $sealed = $H::Seal($record, $publicB)
    $opened = $H::Open($sealed, $privateB, $publicB)
    & $check ($null -ne $opened -and $H::ToHex($opened) -eq $H::ToHex($record)) 'round trip'
    foreach ($i in 0, 8, 80, 120, 146) {
        $bad = [byte[]]$sealed.Clone()
        $bad[$i] = $bad[$i] -bxor 1
        & $check ($null -eq $H::Open($bad, $privateB, $publicB)) "a changed byte $i went unnoticed"
    }
    # Points: the keys above are, a changed one isn't; in an image, the
    # generator is left out.
    & $check ($H::OnCurve($publicA, 0) -and $H::OnCurve($publicB, 0) -and $H::OnCurve($H::Generator, 0)) 'points on the curve'
    $off = [byte[]]$publicB.Clone()
    $off[64] = $off[64] -bxor 1
    & $check (-not $H::OnCurve($off, 0)) 'a point off the curve'
    $image = [byte[]](@(4, 4, 0) + $H::Generator + @(4) * 70 + $publicB + $off + @(4, 1, 2) + $publicB)
    $points = $H::FindPoints($image)
    & $check ($points.Count -eq 1 -and $points[0] -eq $H::ToHex($publicB)) 'the hand-off key in an image'
    # The record, from values shaped as the registry has them, against the
    # digest of SAMPLE in rust/uefi-bt/src/bond.rs.
    $r = New-BondRecord -Peer (ConvertFrom-Address 'C0:00:00:00:00:01') -AddressType 1 -Adapter '020000000002' `
        -Ltk $H::Hex('0F1E2D3C4B5A69788796A5B4C3D2E1F0') -KeyLength 16 -Ediv 0x1234 -ERand 0x123456789ABCDEF0 -AuthReq 0x2D
    & $check ($r.Type -eq 1 -and $r.Static) 'key type'
    & $check ($H::Digest($r.Record) -eq 'e668fd2ee2a48162567b05a3c0f4c40347e473c0fcfa34dacc6238701596cffd') 'the bond digest'
    $sc = New-BondRecord -Peer 0xC00000000001 -AddressType 1 -Adapter '020000000002' -Ltk ([byte[]]::new(16)) -KeyLength 16 -Ediv 0 -ERand 0 -AuthReq 0x09
    & $check ($sc.Type -eq 2) 'a Secure Connections key'
    Say 'selftest passed'
}

# ----- The bond ------------------------------------------------------------

# The record, with what is printed about it. AuthReq is the pairing's
# authentication requirements (Core Spec Vol 3, Part H, 3.5.1): MITM (0x04)
# means the key is authenticated. EDIV and Rand are zero for Secure
# Connections keys, set for legacy ones (BlueZ's key types: 0, 1 legacy; 2, 3
# Secure Connections; odd: authenticated).
function New-BondRecord {
    param([UInt64]$Peer, [UInt32]$AddressType, [string]$Adapter, [byte[]]$Ltk,
        [UInt32]$KeyLength, [UInt64]$Ediv, [UInt64]$ERand, [Nullable[UInt32]]$AuthReq)
    if ($Ltk.Length -ne 16) { throw "the LTK is $($Ltk.Length) bytes, not 16" }
    if ($Ediv -gt 0xFFFF) { throw "EDIV $Ediv doesn't fit 16 bits" }
    if ($KeyLength -lt 7 -or $KeyLength -gt 16) { throw "key length $KeyLength" }
    $random = $AddressType -ne 0
    # A random identity address is a static one: the two top bits set.
    $static = $random -and (($Peer -shr 46) -eq 3)
    if ($random -and -not $static) {
        throw "$(Format-Address $Peer) is a private address, not an identity: the driver can't connect to it"
    }
    $legacy = ($Ediv -ne 0) -or ($ERand -ne 0)
    $authenticated = ($null -ne $AuthReq) -and (($AuthReq -band 0x04) -ne 0)
    $type = ($(if ($legacy) { 0 } else { 2 })) + ($(if ($authenticated) { 1 } else { 0 }))
    [pscustomobject]@{
        Record = [BtKbWin.HandOff]::Record($Peer, $random, (ConvertFrom-Address $Adapter), $Ltk, [byte]$type,
            [byte]$KeyLength, [UInt16]$Ediv, $ERand)
        Type = $type
        Static = $static
        Legacy = $legacy
        Authenticated = $authenticated
    }
}

# Every LE bond Windows has: a device key with an LTK under an adapter key.
function Get-LeBonds {
    $keys = [BtKbWin.BackupKey]::Open($KeysPath)
    if ($null -eq $keys) { return @() }
    try {
        foreach ($adapter in $keys.SubKeys()) {
            if ($adapter -notmatch '^[0-9a-fA-F]{12}$') { continue }
            $ak = [BtKbWin.BackupKey]::Open("$KeysPath\$adapter")
            try {
                foreach ($device in $ak.SubKeys()) {
                    $dk = [BtKbWin.BackupKey]::Open("$KeysPath\$adapter\$device")
                    try {
                        $ltk = $dk.Value('LTK')
                        if ($null -eq $ltk) { continue }
                        $address = Get-UInt $dk.Value('Address')
                        if ($null -eq $address) { $address = ConvertFrom-Address $device }
                        [pscustomobject]@{
                            Adapter = $adapter
                            Device = $device
                            Address = [UInt64]$address
                            AddressType = Get-UInt $dk.Value('AddressType')
                            Ltk = $ltk
                            KeyLength = Get-UInt $dk.Value('KeyLength')
                            Ediv = Get-UInt $dk.Value('EDIV')
                            ERand = Get-UInt $dk.Value('ERand')
                            AuthReq = Get-UInt $dk.Value('AuthReq')
                            HasIrk = $null -ne $dk.Value('IRK')
                            Values = ($dk.ValueNames() | Sort-Object) -join ' '
                        }
                    } finally { $dk.Dispose() }
                }
            } finally { $ak.Dispose() }
        }
    } finally { $keys.Dispose() }
}

function Get-DeviceName([UInt64]$Address) {
    $hex = '{0:X12}' -f $Address
    $d = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like "BTHLE\DEV_$hex\*" } | Select-Object -First 1
    if ($d) { $d.FriendlyName } else { '(no name)' }
}

function Wipe([byte[]]$Bytes) {
    if ($null -ne $Bytes) { [System.Security.Cryptography.CryptographicOperations]::ZeroMemory($Bytes) }
}

# ----- The ESP -------------------------------------------------------------

# The ESP the driver is installed on, as a root path, and how to let go of
# it. A drive letter if it has one; else its volume path; else mountvol /s.
function Open-Esp {
    $parts = @(Get-Partition | Where-Object { $_.GptType -eq $EspType })
    if ($parts.Count -eq 0) { throw 'no EFI system partition' }
    foreach ($p in $parts) {
        foreach ($path in $p.AccessPaths) {
            if ($path -match '^[A-Z]:\\$' -or $path -like '\\?\Volume{*}\') {
                try {
                    if ([IO.File]::Exists($path + $Driver) -or $parts.Count -eq 1) {
                        [void][IO.Directory]::GetFiles($path)
                        return [pscustomobject]@{ Root = $path; Letter = $null }
                    }
                } catch { }
            }
        }
    }
    $used = (Get-PSDrive -PSProvider FileSystem).Name
    $letter = [char[]](90..68) | Where-Object { $used -notcontains [string]$_ } | Select-Object -First 1
    if (-not $letter) { throw 'no free drive letter for the ESP' }
    & mountvol.exe "${letter}:" /s | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "mountvol ${letter}: /s failed" }
    [pscustomobject]@{ Root = "${letter}:\"; Letter = $letter }
}

function Close-Esp($Esp) {
    if ($Esp -and $Esp.Letter) { & mountvol.exe "$($Esp.Letter):" /d | Out-Null }
}

# The hand-off key: -HandOffKey, or the one point in the installed driver.
function Get-HandOffKey($Esp) {
    if ($HandOffKey) {
        $key = [BtKbWin.HandOff]::Hex(($HandOffKey -replace '\s', ''))
        if ($key.Length -ne 65 -or -not [BtKbWin.HandOff]::OnCurve($key, 0)) {
            throw '-HandOffKey is not an uncompressed P-256 point (130 hex digits, starting with 04)'
        }
        return [pscustomobject]@{ Key = $key; From = '-HandOffKey' }
    }
    $path = $Esp.Root + $Driver
    if (-not [IO.File]::Exists($path)) {
        return [pscustomobject]@{ Key = $null; From = "no driver at \$Driver" }
    }
    $points = [BtKbWin.HandOff]::FindPoints([IO.File]::ReadAllBytes($path))
    switch ($points.Count) {
        0 { return [pscustomobject]@{ Key = $null; From = "\$Driver was built without a hand-off key (BT_KB_HANDOFF_KEY)" } }
        1 { return [pscustomobject]@{ Key = [BtKbWin.HandOff]::Hex($points[0]); From = "\$Driver" } }
        default { return [pscustomobject]@{ Key = $null; From = "\$Driver holds $($points.Count) P-256 points; give the key with -HandOffKey" } }
    }
}

# The hand-off in BtKbHandOff as well, non-volatile, for
# bt-kb-handoff.service at the next Linux boot.
function Write-HandOffVariable([byte[]]$Blob) {
    [BtKbWin.Privileges]::Enable('SeSystemEnvironmentPrivilege')
    $attributes = [uint32]0
    $old = [BtKbWin.Firmware]::Read('BtKbHandOff', $Vendor, [ref]$attributes)
    if ($null -ne $old) {
        # The driver's own, from this boot, is volatile, and a variable
        # can't change its attributes: it goes first.
        [BtKbWin.Firmware]::Write('BtKbHandOff', $Vendor, $null, 0)
        Say "Deleted the BtKbHandOff that was there (attributes 0x$('{0:X}' -f $attributes))"
    }
    # NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS
    [BtKbWin.Firmware]::Write('BtKbHandOff', $Vendor, $Blob, 7)
    $back = [BtKbWin.Firmware]::Read('BtKbHandOff', $Vendor, [ref]$attributes)
    if ($null -eq $back -or [BtKbWin.HandOff]::ToHex($back) -ne [BtKbWin.HandOff]::ToHex($Blob) -or $attributes -ne 7) {
        throw 'BtKbHandOff reads back different from what was written'
    }
    Say "Wrote the UEFI variable BtKbHandOff ($($Blob.Length) bytes, non-volatile)."
    Say 'At the next Linux boot bt-kb-handoff.service imports it into BlueZ, if it is installed and enabled.'
}

function Format-Key([byte[]]$Key) {
    $hex = [BtKbWin.HandOff]::ToHex($Key)
    # As scripts/build-rust.sh prints it.
    "$($hex.Substring(0, 10))...$($hex.Substring($hex.Length - 8))"
}

# ----- Main ----------------------------------------------------------------

function Invoke-Main {
    if ($SelfTest) {
        Invoke-SelfTest
        return
    }
    [BtKbWin.Privileges]::Enable('SeBackupPrivilege')

    $bonds = @(Get-LeBonds)
    if ($List) {
        Say "LE bonds in HKLM\$KeysPath (no key is shown):"
        if ($bonds.Count -eq 0) { Say '  none' }
        foreach ($b in $bonds) {
            Say "  $(Format-Address $b.Address)  $(Get-DeviceName $b.Address)  (adapter $(Format-Address (ConvertFrom-Address $b.Adapter)))"
            $kind = if (($b.Ediv -ne 0) -or ($b.ERand -ne 0)) { 'legacy, EDIV/Rand set' } else { 'Secure Connections, EDIV/Rand zero' }
            $authReq = if ($null -eq $b.AuthReq) { 'none' } else { '0x{0:X2}' -f $b.AuthReq }
            Say "      address type $($b.AddressType), key length $($b.KeyLength), $kind, AuthReq $authReq, IRK $(if ($b.HasIrk) { 'present' } else { 'none' })"
            Say "      values: $($b.Values)"
            Wipe $b.Ltk
        }
        $esp = Open-Esp
        try {
            Say "ESP: $($esp.Root)"
            $dir = $esp.Root + 'EFI\btkb'
            if ([IO.Directory]::Exists($dir)) {
                $files = Get-ChildItem -LiteralPath $dir -Force | ForEach-Object {
                    if ($_.PSIsContainer) { "$($_.Name)\" } else { "$($_.Name) ($($_.Length))" }
                }
                Say "  \EFI\btkb: $($files -join ', ')"
            } else {
                Say '  no \EFI\btkb: the driver is not installed'
            }
            $k = Get-HandOffKey $esp
            if ($k.Key) { Say "  hand-off key: $(Format-Key $k.Key), from $($k.From)" } else { Say "  hand-off key: none ($($k.From))" }
        } finally { Close-Esp $esp }
        try {
            [BtKbWin.Privileges]::Enable('SeSystemEnvironmentPrivilege')
            foreach ($name in 'BtKbLastBoot', 'BtKbBoots') {
                $v = [BtKbWin.Firmware]::Read($name, $Vendor)
                $text = if ($null -eq $v) { '(none)' } else { ([Text.Encoding]::UTF8.GetString($v) -replace "`0", '').Trim() }
                Say "$name`: $text"
            }
            $attributes = [uint32]0
            $h = [BtKbWin.Firmware]::Read('BtKbHandOff', $Vendor, [ref]$attributes)
            $what = if ($null -eq $h) { '(none)' } else { "$($h.Length) bytes, $(if ($attributes -band 1) { 'non-volatile (from -Variable)' } else { 'volatile (the driver''s)' })" }
            Say "BtKbHandOff: $what"
        } catch {
            Say "UEFI variables: $($_.Exception.Message)"
        }
        return
    }

    if ($Address) {
        $want = ConvertFrom-Address $Address
        $bonds = @($bonds | Where-Object { $_.Address -eq $want })
        if ($bonds.Count -eq 0) { throw "Windows has no LE bond for $Address (-List shows them)" }
    }
    if ($bonds.Count -eq 0) { throw 'Windows has no LE bond: pair the keyboard in Windows first' }
    if ($bonds.Count -gt 1) {
        foreach ($b in $bonds) { Wipe $b.Ltk }
        $names = ($bonds | ForEach-Object { "$(Format-Address $_.Address) ($(Get-DeviceName $_.Address))" }) -join ', '
        throw "Windows has more than one LE bond ($names): choose with -Address"
    }
    $b = $bonds[0]
    $name = Get-DeviceName $b.Address
    $r = $null
    try {
        if ($null -eq $b.AddressType) { throw "no AddressType for $(Format-Address $b.Address)" }
        $r = New-BondRecord -Peer $b.Address -AddressType $b.AddressType -Adapter $b.Adapter -Ltk $b.Ltk `
            -KeyLength ($(if ($null -eq $b.KeyLength) { 16 } else { $b.KeyLength })) `
            -Ediv ([UInt64]$b.Ediv) -ERand ([UInt64]$b.ERand) -AuthReq $b.AuthReq
    } finally { Wipe $b.Ltk }

    $peerType = if ($r.Static) { 'static' } else { 'public' }
    $keyKind = "$(if ($r.Legacy) { 'legacy' } else { 'Secure Connections' }) $(if ($r.Authenticated) { 'authenticated' } else { 'unauthenticated' })"
    Say "Windows' bond for $(Format-Address $b.Address) ($name, $peerType) on adapter $(Format-Address (ConvertFrom-Address $b.Adapter)):"
    Say "  $keyKind key (BlueZ type $($r.Type)), $($b.KeyLength) bytes"
    Say "  digest $([BtKbWin.HandOff]::Digest($r.Record)): what a driver build that trusts it pins"
    Say "  (scripts/bond-digest.py prints the same for the bond file in Linux)"

    $esp = Open-Esp
    try {
        $k = Get-HandOffKey $esp
        if (-not $k.Key) {
            throw "no hand-off key: $($k.From). Give it with -HandOffKey (Linux: python3 -I scripts/bond-handoff.py pubkey /etc/bt-kb/handoff.key)"
        }
        Say "Encrypting it to the hand-off key $(Format-Key $k.Key) (from $($k.From))"
        $blob = [BtKbWin.HandOff]::Seal($r.Record, $k.Key)
        Wipe $r.Record
        $target = $esp.Root + $Staged
        if ($DryRun) {
            Say "Would write \$Staged ($($blob.Length) bytes)"
            if ($Variable) { Say 'Would write it to the UEFI variable BtKbHandOff too (non-volatile)' }
            return
        }
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
        [IO.File]::WriteAllBytes($target, $blob)
        Say "Wrote \$Staged ($($blob.Length) bytes) on the ESP."
        if ($Variable) { Write-HandOffVariable $blob }
    } finally {
        Close-Esp $esp
        if ($r) { Wipe $r.Record }
    }
    Say ''
    if ($Variable) {
        Say 'Next, in Linux, once the keyboard types there:'
    } else {
        Say 'Next, in Linux (with another keyboard or over SSH: this one types there only afterwards):'
    }
    Say '  scripts/windows-import-bond.sh'
    Say 'It gives the bond to BlueZ, then builds and installs a driver that trusts it.'
}

# Dot-sourced (tests), it only defines the functions.
if ($MyInvocation.InvocationName -eq '.') { return }
try {
    Invoke-Main
} catch {
    Say "windows-export-bond: $($_.Exception.Message)"
    Save-Report
    exit 1
}
Save-Report
