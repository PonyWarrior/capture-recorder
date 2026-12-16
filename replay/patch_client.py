"""Fail-closed copy-and-patch helper for PoE 3.30.0e and 3.29.3d capture replay.

Never modifies the source game installation. Creates a separate client directory
using NTFS junctions (or POSIX symlinks) for large read-only asset folders, patches
a local copy of the client executable with a local login-keys.json keypair, writes
a local gateway_list.txt pointing at the replay Auth listener, and verifies every
patched byte range.
"""

from __future__ import annotations

if __package__ in (None, ""):
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    __package__ = "replay"

import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .crypto import (
    OPENING_DIGEST_KEY_PREFIX,
    STATIC_G,
    STATIC_LEN,
    STATIC_P,
    LoginKeys,
    extract_hnc_mask_from_exe_bytes,
)


class PatchError(ValueError):
    """Raised when a client binary fails pre-patch or post-patch verification."""


@dataclass(frozen=True)
class CodePatch:
    name: str
    offset: int
    expected: bytes
    replacement: bytes


@dataclass(frozen=True)
class ClientPatchProfile:
    version: str
    exe_name: str
    exe_size: int
    exe_sha256: str
    der_offset: int
    der_len: int
    der_prefix: bytes
    client_static_private_offset: int
    server_static_public_offset: int
    static_len: int
    opening_digest_prefix_offset: int
    opening_digest_prefix: bytes
    hnc_mask_offset: int = 0
    code_patches: tuple[CodePatch, ...] = ()
    loose_file_code_patches: tuple[CodePatch, ...] = ()
    alt_exe_names: tuple[str, ...] = ()


# Verified statically against 3.30.0e PathOfExileSteam.exe:
#   .rdata VA = file_offset + 0x140001400
#   0x3020148 (VA 0x143021548): 8-byte OpeningDigestKeyPrefix (loaded at VA 0x14214d4b4)
#   0x3020f40 (VA 0x143022340): 384-byte ServerStaticPublic   (loaded at VA 0x142142a37)
#   0x30210c0 (VA 0x1430224c0): 0x346-byte DSA SPKI DER       (loaded at VA 0x1421429ec)
#   0x3021410 (VA 0x143022810): 384-byte ClientStaticPrivate  (loaded at VA 0x142142a3e)
#   0x3044f60 (VA 0x143046360): 64-byte HNC side-channel mask
#   .text VA = file_offset + 0x140000c00
#   0xe063d0  (VA 0x140e06fd0): detect_platform() -> xor eax, eax; ret (Standalone=0)
#   0x104f76  (VA 0x140105b76): je 0x140105cf3 -> jmp 0x140105cf3; nop (skip SteamAPI_RestartAppIfNecessary + SteamAPI_Init)
#   0xff13e   (VA 0x1400ffd3e): jne 0x1401010c1 -> jmp 0x1401010c1; nop (skip Standalone Patcher)
PROFILE_330E = ClientPatchProfile(
    version="3.30.0e",
    exe_name="PathOfExileSteam.exe",
    exe_size=79_950_680,
    exe_sha256="1569091b29105502f592e4c7f604065ee90aee0bc35f7ee34fb0ea5937b0f137",
    der_offset=0x30210C0,
    der_len=0x346,
    der_prefix=bytes.fromhex("308203423082023506072a8648ce380401"),
    client_static_private_offset=0x3021410,
    server_static_public_offset=0x3020F40,
    static_len=STATIC_LEN,
    opening_digest_prefix_offset=0x3020148,
    opening_digest_prefix=OPENING_DIGEST_KEY_PREFIX,
    hnc_mask_offset=0x3044F60,
    code_patches=(
        CodePatch(
            name="detect_platform_standalone",
            offset=0xE063D0,
            expected=bytes.fromhex("405553"),
            replacement=bytes.fromhex("31c0c3"),
        ),
        CodePatch(
            name="skip_steam_restart_and_init",
            offset=0x104F76,
            expected=bytes.fromhex("0f8477010000"),
            replacement=bytes.fromhex("e97801000090"),
        ),
        CodePatch(
            name="skip_standalone_patcher",
            offset=0xFF13E,
            expected=bytes.fromhex("0f857d130000"),
            replacement=bytes.fromhex("e97e13000090"),
        ),
    ),
)

# Verified statically against 3.29.3d (PathOfExileSteam.exe / Game.exe, build 328228):
#   0x2fc8c48 (VA 0x142fc9c48): 8-byte OpeningDigestKeyPrefix
#   0x2fc96c0 (VA 0x142fca6c0): 384-byte ServerStaticPublic
#   0x2fc91f0 (VA 0x142fca1f0): 0x346-byte DSA SPKI DER
#   0x2fc9540 (VA 0x142fca540): 384-byte ClientStaticPrivate
#   0x2fe9eb0 (VA 0x142feaeb0): 64-byte HNC side-channel mask
#   0xdf8410  (VA 0x140df9010): detect_platform() -> xor eax, eax; ret; nop; nop (Standalone=0)
#   0xf7980   (VA 0x1400f8580): je 0x1400f878d -> jmp 0x1400f878d; nop (skip SteamAPI_RestartAppIfNecessary + SteamAPI_Init)
#   0xfb9de   (VA 0x1400fc5de): jne 0x1400fd95a -> jmp 0x1400fd95a; nop (skip Standalone Patcher)
#   Loose-file layout only (Bundles2/ without Content.ggpk):
#   0xfb826   (VA 0x1400fc426): jne 0x1400fc557 -> jmp 0x1400fc557; nop (skip Content.ggpk open)
#   0x28f2621 (VA 0x1428f3221): xor al, al -> mov al, 1 (bypass bundle index check)
PROFILE_329D = ClientPatchProfile(
    version="3.29.3d",
    exe_name="PathOfExileSteam.exe",
    alt_exe_names=("Game.exe",),
    exe_size=79_394_136,
    exe_sha256="e9ba3d31c4d922e1826ef01d02fd22178a001b29e17264b68fc2446efd41f53d",
    der_offset=0x2FC91F0,
    der_len=0x346,
    der_prefix=bytes.fromhex("308203423082023506072a8648ce380401"),
    client_static_private_offset=0x2FC9540,
    server_static_public_offset=0x2FC96C0,
    static_len=STATIC_LEN,
    opening_digest_prefix_offset=0x2FC8C48,
    opening_digest_prefix=OPENING_DIGEST_KEY_PREFIX,
    hnc_mask_offset=0x2FE9EB0,
    code_patches=(
        CodePatch(
            name="detect_platform_standalone",
            offset=0xDF8410,
            expected=bytes.fromhex("48895c2420"),
            replacement=bytes.fromhex("31c0c39090"),
        ),
        CodePatch(
            name="skip_steam_restart_and_init",
            offset=0xF7980,
            expected=bytes.fromhex("0f8407020000"),
            replacement=bytes.fromhex("e90802000090"),
        ),
        CodePatch(
            name="skip_standalone_patcher",
            offset=0xFB9DE,
            expected=bytes.fromhex("0f8576130000"),
            replacement=bytes.fromhex("e97713000090"),
        ),
    ),
    loose_file_code_patches=(
        CodePatch(
            name="skip_content_ggpk",
            offset=0xFB826,
            expected=bytes.fromhex("0f852b010000"),
            replacement=bytes.fromhex("e92c01000090"),
        ),
        CodePatch(
            name="bypass_bundle_index_check",
            offset=0x28F2621,
            expected=bytes.fromhex("32c0"),
            replacement=bytes.fromhex("b001"),
        ),
    ),
)

PROFILES: dict[str, ClientPatchProfile] = {
    "3.30.0e": PROFILE_330E,
    "3.29.3d": PROFILE_329D,
}


def detect_profile(exe_bytes: bytes) -> ClientPatchProfile:
    """Detect client profile by exact unpatched size + SHA-256 (or patched size + DER sentinel)."""
    size = len(exe_bytes)
    sha = hashlib.sha256(exe_bytes).hexdigest()
    for prof in PROFILES.values():
        if prof.exe_size == size and prof.exe_sha256 == sha:
            return prof
    # Fallback for already-patched binaries during verify-patch --version auto
    for prof in PROFILES.values():
        if prof.exe_size == size and exe_bytes[prof.der_offset : prof.der_offset + 2] == b"\x30\x82":
            pfx_off = prof.opening_digest_prefix_offset
            if exe_bytes[pfx_off : pfx_off + len(prof.opening_digest_prefix)] == prof.opening_digest_prefix:
                return prof
    raise PatchError(f"Unrecognized client binary (size={size}, sha256={sha[:16]}...)")


def get_profile(version: str = "auto", exe_bytes: Optional[bytes] = None) -> ClientPatchProfile:
    if version == "auto":
        if exe_bytes is None:
            raise PatchError("Cannot auto-detect profile without executable bytes")
        return detect_profile(exe_bytes)
    if version not in PROFILES:
        raise PatchError(f"Unsupported client version {version!r}; expected one of {tuple(PROFILES)}")
    return PROFILES[version]


# OID 1.2.840.10040.4.1 (id-dsa) DER TLV
_OID_DSA_TLV = bytes.fromhex("06072a8648ce380401")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER integer must be non-negative")
    raw = b"\x00" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def encode_dsa_spki_der(keys: LoginKeys) -> bytes:
    """Encode DSA public key (p, q, g, y) as X.509 SubjectPublicKeyInfo DER."""
    params = _der_tlv(0x30, _der_int(keys.dsa_p) + _der_int(keys.dsa_q) + _der_int(keys.dsa_g))
    alg_id = _der_tlv(0x30, _OID_DSA_TLV + params)
    pub_bitstring = _der_tlv(0x03, b"\x00" + _der_int(keys.dsa_y))
    return _der_tlv(0x30, alg_id + pub_bitstring)


def extract_client_static_public(
    exe_bytes: bytes,
    profile: Optional[ClientPatchProfile] = None,
) -> int:
    """Derive clientStaticPublic = g^ClientStaticPrivate mod p from a client executable."""
    prof = profile if profile is not None else detect_profile(exe_bytes)
    off = prof.client_static_private_offset
    cpriv_bytes = exe_bytes[off : off + prof.static_len]
    if len(cpriv_bytes) != prof.static_len:
        raise PatchError("Truncated ClientStaticPrivate in client binary")
    cpriv = int.from_bytes(cpriv_bytes, "big")
    return pow(STATIC_G, cpriv, STATIC_P)


def extract_hnc_mask(
    exe_bytes: bytes,
    profile: Optional[ClientPatchProfile] = None,
) -> bytes:
    """Read and SHA-256-verify the 64-byte HNC mask embedded in a PoE client binary."""
    prof = profile if profile is not None else detect_profile(exe_bytes)
    if prof.hnc_mask_offset <= 0:
        raise PatchError(f"Profile {prof.version} has no hnc_mask_offset configured")
    try:
        return extract_hnc_mask_from_exe_bytes(exe_bytes, prof.hnc_mask_offset)
    except ValueError as exc:
        raise PatchError(str(exc)) from exc


def _check_client_static_private(buf: bytes | bytearray, keys: LoginKeys, profile: ClientPatchProfile) -> None:
    off = profile.client_static_private_offset
    cpriv_bytes = buf[off : off + profile.static_len]
    cpriv = int.from_bytes(cpriv_bytes, "big")
    cpub = pow(STATIC_G, cpriv, STATIC_P)
    if cpub != keys.client_static_public:
        raise PatchError(
            "ClientStaticPrivate in binary does not match login-keys.json clientStaticPublic"
        )


def patch_exe_bytes(
    orig_bytes: bytes,
    keys: LoginKeys,
    profile: ClientPatchProfile = PROFILE_330E,
    *,
    loose_files: bool = False,
) -> bytes:
    """Validate original client bytes (fail-closed) and return patched bytes."""
    if not orig_bytes:
        raise PatchError("Original executable is empty")
    if len(orig_bytes) != profile.exe_size:
        raise PatchError(
            f"Size mismatch for {profile.version}: expected {profile.exe_size}, got {len(orig_bytes)}"
        )
    actual_sha = hashlib.sha256(orig_bytes).hexdigest()
    if actual_sha != profile.exe_sha256:
        raise PatchError(
            f"SHA-256 mismatch for {profile.version}: expected {profile.exe_sha256}, got {actual_sha}"
        )

    der_off = profile.der_offset
    if orig_bytes[der_off : der_off + len(profile.der_prefix)] != profile.der_prefix:
        raise PatchError(f"Missing DSA DER prefix sentinel at 0x{der_off:x}")
    if orig_bytes.find(profile.der_prefix, der_off + 1) >= 0:
        raise PatchError("DSA DER prefix sentinel is not unique in binary")

    pfx_off = profile.opening_digest_prefix_offset
    if orig_bytes[pfx_off : pfx_off + len(profile.opening_digest_prefix)] != profile.opening_digest_prefix:
        raise PatchError(f"Missing OpeningDigestKeyPrefix sentinel at 0x{pfx_off:x}")

    _check_client_static_private(orig_bytes, keys, profile)

    active_patches = profile.code_patches + (profile.loose_file_code_patches if loose_files else ())
    for cp in active_patches:
        if len(cp.expected) != len(cp.replacement):
            raise PatchError(f"CodePatch {cp.name} length mismatch")
        if orig_bytes[cp.offset : cp.offset + len(cp.expected)] != cp.expected:
            raise PatchError(
                f"CodePatch {cp.name} sentinel mismatch at 0x{cp.offset:x}"
            )

    new_der = encode_dsa_spki_der(keys)
    if len(new_der) != profile.der_len:
        raise PatchError(
            f"Encoded DSA DER length mismatch: expected 0x{profile.der_len:x}, got 0x{len(new_der):x}"
        )
    new_srv_pub = keys.server_static_public.to_bytes(profile.static_len, "big")

    patched = bytearray(orig_bytes)
    patched[der_off : der_off + profile.der_len] = new_der
    srv_off = profile.server_static_public_offset
    patched[srv_off : srv_off + profile.static_len] = new_srv_pub
    for cp in active_patches:
        patched[cp.offset : cp.offset + len(cp.replacement)] = cp.replacement
    return bytes(patched)


def verify_patched_bytes(
    patched_bytes: bytes,
    keys: LoginKeys,
    *,
    orig_bytes: Optional[bytes] = None,
    profile: ClientPatchProfile = PROFILE_330E,
    loose_files: Optional[bool] = None,
) -> None:
    """Verify patched executable bytes match login-keys.json and nothing else changed."""
    if not patched_bytes:
        raise PatchError("Patched executable is empty")
    if len(patched_bytes) != profile.exe_size:
        raise PatchError(
            f"Patched size mismatch: expected {profile.exe_size}, got {len(patched_bytes)}"
        )

    expected_der = encode_dsa_spki_der(keys)
    if len(expected_der) != profile.der_len:
        raise PatchError(
            f"Expected DER length 0x{profile.der_len:x}, got 0x{len(expected_der):x}"
        )
    der_off = profile.der_offset
    if patched_bytes[der_off : der_off + profile.der_len] != expected_der:
        raise PatchError(f"DSA DER at 0x{der_off:x} does not match login-keys.json")

    srv_off = profile.server_static_public_offset
    expected_srv_pub = keys.server_static_public.to_bytes(profile.static_len, "big")
    if patched_bytes[srv_off : srv_off + profile.static_len] != expected_srv_pub:
        raise PatchError(f"ServerStaticPublic at 0x{srv_off:x} does not match login-keys.json")

    _check_client_static_private(patched_bytes, keys, profile)

    pfx_off = profile.opening_digest_prefix_offset
    if patched_bytes[pfx_off : pfx_off + len(profile.opening_digest_prefix)] != profile.opening_digest_prefix:
        raise PatchError(f"OpeningDigestKeyPrefix at 0x{pfx_off:x} was modified")

    for cp in profile.code_patches:
        if patched_bytes[cp.offset : cp.offset + len(cp.replacement)] != cp.replacement:
            raise PatchError(f"CodePatch {cp.name} at 0x{cp.offset:x} was not applied")

    applied_loose = False
    if profile.loose_file_code_patches:
        states = []
        for cp in profile.loose_file_code_patches:
            cur = patched_bytes[cp.offset : cp.offset + len(cp.replacement)]
            if cur == cp.replacement:
                states.append(True)
            elif cur == cp.expected:
                states.append(False)
            else:
                raise PatchError(f"CodePatch {cp.name} at 0x{cp.offset:x} has unexpected bytes")
        if len(set(states)) != 1:
            raise PatchError("Loose-file code patches are only partially applied")
        applied_loose = states[0]
        if loose_files is not None and applied_loose != loose_files:
            raise PatchError(
                f"Loose-file code patches expected={loose_files}, found={applied_loose}"
            )

    if orig_bytes is not None:
        if not orig_bytes:
            raise PatchError("Original executable is empty")
        if len(orig_bytes) != len(patched_bytes):
            raise PatchError("Original and patched binary lengths differ")
        orig_sha = hashlib.sha256(orig_bytes).hexdigest()
        if orig_sha != profile.exe_sha256:
            raise PatchError(
                f"Original executable SHA-256 mismatch for {profile.version}: "
                f"expected {profile.exe_sha256}, got {orig_sha}"
            )
        active_patches = profile.code_patches + (profile.loose_file_code_patches if applied_loose else ())
        spans = sorted(
            [
                (srv_off, srv_off + profile.static_len),
                (der_off, der_off + profile.der_len),
                *((cp.offset, cp.offset + len(cp.replacement)) for cp in active_patches),
            ]
        )
        cursor = 0
        for start, end in spans:
            if patched_bytes[cursor:start] != orig_bytes[cursor:start]:
                raise PatchError(f"Unexpected byte modification in untouched range 0x{cursor:x}..0x{start:x}")
            cursor = end
        if patched_bytes[cursor:] != orig_bytes[cursor:]:
            raise PatchError(f"Unexpected byte modification in untouched range 0x{cursor:x}..EOF")


def format_gateway_list(
    auth_host: str = "127.0.0.1",
    auth_port: int = 20481,
    orig_bytes: Optional[bytes] = None,
) -> bytes:
    """Return UTF-16LE-with-BOM gateway_list.txt pointing to auth_host:auth_port."""
    target = f"{auth_host}:{auth_port}"
    if orig_bytes:
        text = (
            orig_bytes[2:].decode("utf-16-le")
            if orig_bytes[:2] == b"\xff\xfe"
            else orig_bytes.decode("utf-8", errors="replace")
        )
        lines = []
        for raw_line in text.splitlines():
            if not raw_line.strip():
                continue
            parts = raw_line.split(";")
            if len(parts) >= 3:
                parts[2] = target
                if len(parts) >= 4:
                    parts[3] = auth_host
            lines.append(";".join(parts))
        out_text = "\r\n".join(lines) + "\r\n"
    else:
        out_text = f"LocalReplay;Local Replay;{target};{auth_host};false\r\n"
    return b"\xff\xfe" + out_text.encode("utf-16-le")


def _is_windows_reparse_point(path: Path) -> bool:
    if os.name != "nt":
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _is_loose_file_layout(src_dir: Path) -> bool:
    return (src_dir / "Bundles2").is_dir() and not (src_dir / "Content.ggpk").is_file()


def _make_dir_junction(link_path: Path, target_path: Path) -> None:
    is_junc = getattr(link_path, "is_junction", None)
    is_reparse = (callable(is_junc) and is_junc()) or _is_windows_reparse_point(link_path)
    is_sym = link_path.is_symlink()
    already_link = is_sym or is_reparse
    if link_path.exists() or is_sym or is_reparse:
        if already_link:
            if link_path.resolve() == target_path.resolve():
                return
            if is_reparse and (not is_sym or (os.name == "nt" and link_path.is_dir())):
                link_path.rmdir()
            else:
                link_path.unlink()
        else:
            raise PatchError(f"Destination subdirectory already exists and is not a link: {link_path}")
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise PatchError(f"mklink /J failed for {link_path}: {proc.stderr.strip() or proc.stdout.strip()}")
    else:
        os.symlink(target_path, link_path, target_is_directory=True)


def find_source_exe(src: Path, profile: Optional[ClientPatchProfile] = None) -> Path:
    """Locate a supported PoE executable inside source directory (or accept direct exe path)."""
    if src.is_file():
        return src
    if profile is not None:
        for name in (profile.exe_name, *profile.alt_exe_names):
            cand = src / name
            if cand.is_file():
                return cand
        raise PatchError(f"Source executable not found in {src}: tried {(profile.exe_name, *profile.alt_exe_names)}")
    for prof in PROFILES.values():
        for name in (prof.exe_name, *prof.alt_exe_names):
            cand = src / name
            if cand.is_file():
                return cand
    raise PatchError(f"No supported client executable found in {src}")


def prepare_scratch_client(
    source_dir: Path | str,
    dest_dir: Path | str,
    keys: LoginKeys,
    *,
    auth_host: str = "127.0.0.1",
    auth_port: int = 20481,
    profile: Optional[ClientPatchProfile] = PROFILE_330E,
) -> Path:
    """Create a patched client copy in dest_dir without modifying source_dir."""
    src = Path(source_dir).resolve()
    dst = Path(dest_dir).resolve()
    if not src.is_dir():
        raise PatchError(f"Source client directory does not exist or is not a directory: {src}")
    if dst == src or src in dst.parents or dst in src.parents:
        raise PatchError(f"Destination {dst} must not overlap with source directory {src}")

    if profile is None:
        src_exe = find_source_exe(src, None)
        orig_bytes = src_exe.read_bytes()
        profile = detect_profile(orig_bytes)
    else:
        src_exe = find_source_exe(src, profile)
        orig_bytes = src_exe.read_bytes()

    loose_files = _is_loose_file_layout(src)
    patched_bytes = patch_exe_bytes(orig_bytes, keys, profile, loose_files=loose_files)
    verify_patched_bytes(
        patched_bytes,
        keys,
        orig_bytes=orig_bytes,
        profile=profile,
        loose_files=loose_files,
    )

    orig_gw: Optional[bytes] = None
    for gw_cand in (src / "gateway_list.txt", src / "Bundles2" / "gateway_list.txt"):
        if gw_cand.is_file():
            orig_gw = gw_cand.read_bytes()
            break

    dst.mkdir(parents=True, exist_ok=True)

    # Junction/symlink read-only asset directories (Bundles2/, Art/, FMOD/, etc.)
    skip_dirs = {
        ".depotdownloader",
        "logs",
        "mods",
        "shadercached3d11.packed",
        "shadercached3d12.packed",
        "shadercachevulkan.packed",
        "cachedhlslshaders",
    }
    skip_files = {
        profile.exe_name.lower(),
        *(n.lower() for n in profile.alt_exe_names),
        "pathofexile.exe",
        "pathofexile_x64.exe",
        "pathofexile_x64steam.exe",
        "gateway_list.txt",
    }
    for entry in sorted(src.iterdir()):
        low = entry.name.lower()
        if entry.is_dir():
            if low in skip_dirs or low.startswith("shadercache"):
                continue
            _make_dir_junction(dst / entry.name, entry)
        elif entry.is_file():
            if low in skip_files:
                continue
            target_file = dst / entry.name
            if target_file.exists():
                src_st = entry.stat()
                dst_st = target_file.stat()
                if dst_st.st_size == src_st.st_size and dst_st.st_mtime_ns == src_st.st_mtime_ns:
                    continue
            shutil.copy2(entry, target_file)

    (dst / "gateway_list.txt").write_bytes(format_gateway_list(auth_host, auth_port, orig_gw))

    dst_exe = dst / src_exe.name
    tmp_exe = dst_exe.with_name(f".{dst_exe.name}.{os.getpid()}.tmp")
    tmp_exe.write_bytes(patched_bytes)
    os.replace(tmp_exe, dst_exe)

    return dst_exe


def main() -> int:
    import argparse

    default_keys = Path(__file__).resolve().parent / "login-keys.json"

    ap = argparse.ArgumentParser(description="Prepare a patched PoE client copy for capture-replay")
    ap.add_argument("--source-dir", required=True, help="Clean/read-only source client directory")
    ap.add_argument("--dest-dir", required=True, help="Destination directory for patched copy")
    ap.add_argument("--keys-json", default=str(default_keys), help="Path to login-keys.json")
    ap.add_argument("--auth-host", default="127.0.0.1", help="Auth host for gateway_list.txt")
    ap.add_argument("--auth-port", type=int, default=20481, help="Auth port for gateway_list.txt")
    ap.add_argument("--version", default="auto", choices=("auto", *PROFILES.keys()), help="Client profile")
    args = ap.parse_args()

    keys = LoginKeys.from_json(args.keys_json)
    prof = None if args.version == "auto" else get_profile(args.version)
    dst_exe = prepare_scratch_client(
        args.source_dir,
        args.dest_dir,
        keys,
        auth_host=args.auth_host,
        auth_port=args.auth_port,
        profile=prof,
    )
    print(f"Prepared patched client: {dst_exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
