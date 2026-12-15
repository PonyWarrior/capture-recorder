"""Synchronized background screenshot and fail-closed VB-CABLE audio hooks (Windows)."""

from __future__ import annotations

import ctypes
import logging
import queue
import sys
import threading
import time
import wave
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if sys.platform == "win32":
    import ctypes.wintypes as W
else:  # pragma: no cover - non-Windows import safety
    W = None  # type: ignore[assignment]

log = logging.getLogger("capture_replay.hooks")


class HookError(RuntimeError):
    pass


class AudioHookError(HookError):
    pass


def _require_windows(err_cls: type[HookError] = HookError) -> None:
    if sys.platform != "win32" or W is None:
        raise err_cls("Windows-only hook is not supported on this platform")


# ---------------------------------------------------------------------------
# Background PrintWindow screenshots (zero focus theft)
# ---------------------------------------------------------------------------


_WIN32_FUNCS = None


def _win32():
    """Return (user32, gdi32) private WinDLL handles with explicit 64-bit prototypes."""
    global _WIN32_FUNCS
    _require_windows()
    if _WIN32_FUNCS is not None:
        return _WIN32_FUNCS

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

    user32.IsWindowVisible.argtypes = [W.HWND]
    user32.IsWindowVisible.restype = W.BOOL
    user32.GetClientRect.argtypes = [W.HWND, ctypes.POINTER(W.RECT)]
    user32.GetClientRect.restype = W.BOOL
    user32.GetWindowRect.argtypes = [W.HWND, ctypes.POINTER(W.RECT)]
    user32.GetWindowRect.restype = W.BOOL
    user32.GetWindowThreadProcessId.argtypes = [W.HWND, ctypes.POINTER(W.DWORD)]
    user32.GetWindowThreadProcessId.restype = W.DWORD
    user32.GetClassNameW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.EnumWindows.argtypes = [ctypes.c_void_p, W.LPARAM]
    user32.EnumWindows.restype = W.BOOL
    user32.SetProcessDPIAware.argtypes = []
    user32.SetProcessDPIAware.restype = W.BOOL
    user32.GetDC.argtypes = [W.HWND]
    user32.GetDC.restype = W.HDC
    user32.ReleaseDC.argtypes = [W.HWND, W.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.PrintWindow.argtypes = [W.HWND, W.HDC, W.UINT]
    user32.PrintWindow.restype = W.BOOL

    gdi32.CreateCompatibleDC.argtypes = [W.HDC]
    gdi32.CreateCompatibleDC.restype = W.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [W.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = W.HBITMAP
    gdi32.SelectObject.argtypes = [W.HDC, W.HGDIOBJ]
    gdi32.SelectObject.restype = W.HGDIOBJ
    gdi32.DeleteObject.argtypes = [W.HGDIOBJ]
    gdi32.DeleteObject.restype = W.BOOL
    gdi32.DeleteDC.argtypes = [W.HDC]
    gdi32.DeleteDC.restype = W.BOOL
    gdi32.GetDIBits.argtypes = [
        W.HDC,
        W.HBITMAP,
        W.UINT,
        W.UINT,
        ctypes.c_void_p,
        ctypes.c_void_p,
        W.UINT,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int

    _WIN32_FUNCS = (user32, gdi32)
    return _WIN32_FUNCS


def _enum_top_windows() -> List[Tuple[int, int, str, str]]:
    """Return [(hwnd, pid, cls_name, title)] for visible non-zero top-level windows."""
    user32, _gdi32 = _win32()
    results: List[Tuple[int, int, str, str]] = []

    @ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
    def cb(hwnd, _lp):
        if not user32.IsWindowVisible(hwnd):
            return True
        rect = W.RECT()
        if not user32.GetClientRect(hwnd, ctypes.byref(rect)) or rect.right <= 0 or rect.bottom <= 0:
            return True
        pid = W.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        cbuf = ctypes.create_unicode_buffer(128)
        tbuf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cbuf, 128)
        user32.GetWindowTextW(hwnd, tbuf, 256)
        results.append((int(hwnd), int(pid.value), cbuf.value, tbuf.value))
        return True

    user32.EnumWindows(cb, 0)
    return results


def _is_exe_in_dir(exe: str, root: Path) -> bool:
    """Return True if *exe* resides inside *root* (with path-component boundary)."""
    try:
        exe_path = Path(exe).resolve()
        root_path = root.resolve()
        if sys.platform == "win32":
            return Path(str(exe_path).lower()).is_relative_to(Path(str(root_path).lower()))
        return exe_path.is_relative_to(root_path)
    except OSError:
        return False


def find_client_hwnd(
    *,
    pid: Optional[int] = None,
    client_dir: Optional[Path] = None,
) -> Optional[Tuple[int, int]]:
    """Locate the main PoE client window (hwnd, pid) without touching foreground focus."""
    _require_windows()
    import psutil

    resolved_dir = Path(client_dir).resolve() if client_dir is not None else None
    candidates: List[Tuple[int, int, int]] = []
    for hwnd, wpid, cls_name, title in _enum_top_windows():
        if pid is not None and wpid != pid:
            continue
        if resolved_dir is not None:
            try:
                exe = psutil.Process(wpid).exe()
            except (psutil.Error, OSError):
                continue
            if not exe or not _is_exe_in_dir(exe, resolved_dir):
                continue
        elif "poe" not in cls_name.lower() and "path of exile" not in title.lower():
            continue
        area = 0
        try:
            user32, _gdi32 = _win32()
            r = W.RECT()
            if user32.GetClientRect(hwnd, ctypes.byref(r)):
                area = int(r.right * r.bottom)
        except Exception:
            pass
        score = area + (1_000_000_000 if cls_name == "POEWindowClass" else 0)
        candidates.append((score, hwnd, wpid))

    if not candidates:
        return None
    candidates.sort(reverse=True)
    _, best_hwnd, best_pid = candidates[0]
    return best_hwnd, best_pid


def capture_window_png(hwnd: int, out_path: Path, *, flags: int = 3) -> Path:
    """Capture a background window via Win32 PrintWindow (PW_CLIENTONLY | PW_RENDERFULLCONTENT)."""
    user32, gdi32 = _win32()
    from PIL import Image

    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass

    rect = W.RECT()
    if flags & 1:
        if not user32.GetClientRect(hwnd, ctypes.byref(rect)):
            raise HookError(f"GetClientRect failed for hwnd=0x{hwnd:x}")
    else:
        if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            raise HookError(f"GetWindowRect failed for hwnd=0x{hwnd:x}")
        rect = W.RECT(0, 0, rect.right - rect.left, rect.bottom - rect.top)
    w, h = int(rect.right), int(rect.bottom)
    if w <= 0 or h <= 0:
        raise HookError(f"Window 0x{hwnd:x} has empty client rect ({w}x{h})")

    dc = user32.GetDC(hwnd)
    if not dc:
        raise HookError(f"GetDC failed for hwnd=0x{hwnd:x}")
    mdc = None
    bmp = None
    old = None
    try:
        mdc = gdi32.CreateCompatibleDC(dc)
        if not mdc:
            raise HookError(f"CreateCompatibleDC failed for hwnd=0x{hwnd:x}")
        bmp = gdi32.CreateCompatibleBitmap(dc, w, h)
        if not bmp:
            raise HookError(f"CreateCompatibleBitmap failed for hwnd=0x{hwnd:x} ({w}x{h})")
        old = gdi32.SelectObject(mdc, bmp)
        if not old:
            raise HookError(f"SelectObject failed for hwnd=0x{hwnd:x}")
        ok = user32.PrintWindow(hwnd, mdc, flags)
        if not ok:
            raise HookError(f"PrintWindow failed for hwnd=0x{hwnd:x}")
        bi = (ctypes.c_uint32 * 10)(40, w, (-h) & 0xFFFFFFFF, 1 | (32 << 16), 0, 0, 0, 0, 0, 0)
        buf = ctypes.create_string_buffer(w * h * 4)
        scanlines = gdi32.GetDIBits(mdc, bmp, 0, h, buf, bi, 0)
        if scanlines <= 0:
            raise HookError(f"GetDIBits failed for hwnd=0x{hwnd:x}")
    finally:
        if mdc and old:
            gdi32.SelectObject(mdc, old)
        if bmp:
            gdi32.DeleteObject(bmp)
        if mdc:
            gdi32.DeleteDC(mdc)
        user32.ReleaseDC(hwnd, dc)

    img = Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path)
    return out_path


class ScreenshotHook:
    """Event-driven and optional interval PrintWindow screenshot hook."""

    def __init__(
        self,
        shots_dir: Path,
        *,
        client_dir: Optional[Path] = None,
        pid: Optional[int] = None,
        interval_s: Optional[float] = None,
        event_delay_s: float = 1.5,
    ) -> None:
        self.shots_dir = Path(shots_dir)
        self.client_dir = Path(client_dir) if client_dir is not None else None
        self.pid = pid
        self.interval_s = interval_s
        self.event_delay_s = max(0.0, float(event_delay_s))
        self.captured: List[Path] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._q: "queue.Queue[Tuple[str, float]]" = queue.Queue()
        self._worker: Optional[threading.Thread] = None

    def start(self) -> None:
        _require_windows()
        self.shots_dir.mkdir(parents=True, exist_ok=True)
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="capture-replay-shots", daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=3.0)
            self._worker = None

    def on_event(self, name: str, info: dict) -> None:
        label = name
        if "zone_index" in info:
            label = f"{name}_z{info['zone_index']}"
        elif "to_zone" in info:
            label = f"{name}_z{info['from_zone']}to{info['to_zone']}"
        delay = self.event_delay_s if name == "zone_enter" else 0.25
        self._q.put((label, time.monotonic() + delay))

    def _grab(self, tag: str) -> Optional[Path]:
        try:
            found = find_client_hwnd(pid=self.pid, client_dir=self.client_dir)
        except Exception as exc:
            log.warning("[shots] window lookup failed (%s): %s", tag, exc)
            return None
        if found is None:
            return None
        hwnd, _wpid = found
        with self._lock:
            idx = self._seq
            self._seq += 1
            out = self.shots_dir / f"{idx:03d}_{tag}.png"
        try:
            path = capture_window_png(hwnd, out)
            self.captured.append(path)
            log.info("[shots] saved %s", path)
            return path
        except Exception as exc:
            log.warning("[shots] failed (%s): %s", tag, exc)
            return None

    def _run(self) -> None:
        t0 = time.monotonic()
        next_tick = (t0 + self.interval_s) if (self.interval_s and self.interval_s > 0) else None
        pending: List[Tuple[str, float]] = []
        while not self._stop.is_set():
            try:
                while True:
                    pending.append(self._q.get_nowait())
            except queue.Empty:
                pass

            now = time.monotonic()
            remaining: List[Tuple[str, float]] = []
            for label, due in pending:
                if now >= due:
                    self._grab(label)
                else:
                    remaining.append((label, due))
            pending = remaining

            if next_tick is not None and now >= next_tick:
                self._grab(f"t{int(now - t0):04d}s")
                next_tick = now + float(self.interval_s)

            self._stop.wait(0.1)


# ---------------------------------------------------------------------------
# Fail-closed VB-CABLE per-PID audio capture (never touches Windows defaults)
# ---------------------------------------------------------------------------

CABLE_RENDER_LABEL = "CABLE Input (VB-Audio Virtual Cable)"
CABLE_CAPTURE_LABEL = "CABLE Output (VB-Audio Virtual Cable)"


def _ensure_audio_deps():
    """Import Windows WASAPI/COM audio dependencies (comtypes/pycaw/sounddevice/numpy)."""
    _require_windows(AudioHookError)
    try:
        import comtypes
        import numpy as np
        import sounddevice as sd
        from pycaw.pycaw import AudioUtilities, EDataFlow, ERole
        return comtypes, np, sd, AudioUtilities, EDataFlow, ERole
    except ImportError as exc:
        raise AudioHookError(
            f"VB-CABLE audio dependencies unavailable (install comtypes, pycaw, sounddevice, numpy, psutil): {exc}"
        ) from exc


def _set_app_render_endpoint(comtypes, pid: int, endpoint_id: str) -> None:
    """Bind per-PID render endpoint via Windows AudioPolicyConfig without touching system defaults."""
    _require_windows(AudioHookError)

    IID_IInspectable = comtypes.GUID("{AF86E2E0-B12D-4c6a-9C5A-D7AA65101E90}")
    IID_IPolicyFactory = comtypes.GUID("{2A59116D-6C4F-45E0-A74F-707E3FEF9258}")

    class HSTRING_HEADER(ctypes.Structure):
        _fields_ = [("Reserved", ctypes.c_byte * 24)]

    combase = ctypes.WinDLL("combase")
    combase.RoInitialize.argtypes = [ctypes.c_int]
    combase.RoInitialize.restype = ctypes.HRESULT
    combase.RoUninitialize.argtypes = []
    combase.RoUninitialize.restype = None
    combase.WindowsCreateStringReference.argtypes = [
        W.LPCWSTR,
        W.UINT,
        ctypes.POINTER(HSTRING_HEADER),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    combase.WindowsCreateStringReference.restype = ctypes.HRESULT
    combase.RoGetActivationFactory.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(comtypes.GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    combase.RoGetActivationFactory.restype = ctypes.HRESULT

    hr_ro = combase.RoInitialize(1)
    # S_OK (0) / S_FALSE (1) require matching RoUninitialize; RPC_E_CHANGED_MODE (0x80010106) means already init.
    ro_initialized = hr_ro in (0, 1)
    if hr_ro < 0 and (hr_ro & 0xFFFFFFFF) != 0x80010106:
        raise AudioHookError(f"RoInitialize failed hr=0x{hr_ro & 0xFFFFFFFF:08x}")

    def hstr(s: str):
        # Keep the backing wchar_t buffer alive alongside HSTRING_HEADER:
        # WindowsCreateStringReference stores the pointer without copying, and
        # Python 3.12+ frees temporary c_wchar_p buffers after the call returns.
        buf = ctypes.create_unicode_buffer(s)
        hdr = HSTRING_HEADER()
        h = ctypes.c_void_p()
        hr = combase.WindowsCreateStringReference(buf, len(s), ctypes.byref(hdr), ctypes.byref(h))
        if hr < 0:
            raise AudioHookError(f"WindowsCreateStringReference failed hr=0x{hr & 0xFFFFFFFF:08x}")
        return h, hdr, buf

    def _release_com(ptr: ctypes.c_void_p) -> None:
        if ptr.value:
            rel = ctypes.cast(
                ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0][2],
                ctypes.WINFUNCTYPE(W.ULONG, ctypes.c_void_p),
            )
            rel(ptr)

    unk = ctypes.c_void_p()
    fac = ctypes.c_void_p()
    try:
        cls_h, _hdr_cls, _buf_cls = hstr("Windows.Media.Internal.AudioPolicyConfig")
        hr = combase.RoGetActivationFactory(cls_h, ctypes.byref(IID_IInspectable), ctypes.byref(unk))
        if hr < 0 or not unk.value:
            raise AudioHookError(f"RoGetActivationFactory AudioPolicyConfig failed hr=0x{hr & 0xFFFFFFFF:08x}")

        qi = ctypes.cast(
            ctypes.cast(unk, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0][0],
            ctypes.WINFUNCTYPE(
                ctypes.HRESULT,
                ctypes.c_void_p,
                ctypes.POINTER(comtypes.GUID),
                ctypes.POINTER(ctypes.c_void_p),
            ),
        )
        hr = qi(unk, ctypes.byref(IID_IPolicyFactory), ctypes.byref(fac))
        if hr < 0 or not fac.value:
            raise AudioHookError(f"QueryInterface AudioPolicyConfig failed hr=0x{hr & 0xFFFFFFFF:08x}")

        vt = ctypes.cast(fac, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        set_fn = ctypes.cast(
            vt[25],
            ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, W.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_void_p),
        )
        ep_h, _hdr_ep, _buf_ep = hstr(endpoint_id)
        for role in (0, 2):  # eConsole, eCommunications
            hr = set_fn(fac, pid, 0, role, ep_h)
            if hr < 0:
                raise AudioHookError(f"SetPersistedDefaultAudioEndpoint failed hr=0x{hr & 0xFFFFFFFF:08x}")
    finally:
        _release_com(fac)
        _release_com(unk)
        if ro_initialized:
            combase.RoUninitialize()


class AudioCaptureHook:
    """Fail-closed per-PID VB-CABLE audio router + WASAPI WAV recorder."""

    def __init__(
        self,
        wav_path: Path,
        *,
        client_dir: Optional[Path] = None,
        pid: Optional[int] = None,
        samplerate: int = 48000,
        channels: int = 2,
        on_fail_closed=None,
    ) -> None:
        self.wav_path = Path(wav_path)
        self.client_dir = Path(client_dir).resolve() if client_dir is not None else None
        self.pid = pid
        self.samplerate = samplerate
        self.channels = channels
        self.on_fail_closed = on_fail_closed
        self.routed_pids: List[int] = []
        self.frames_written: int = 0
        self.stray_session_detected: Optional[str] = None
        self._stop = threading.Event()
        self._guard_thread: Optional[threading.Thread] = None
        self._stream = None
        self._wav: Optional[wave.Wave_write] = None
        self._wav_lock = threading.Lock()
        self._pids_lock = threading.Lock()
        self._cable_render_id: Optional[str] = None
        self._sd_cap_idx: Optional[int] = None
        self._deps = None

    def _require_target_scope(self) -> None:
        if self.pid is None and self.client_dir is None:
            raise AudioHookError(
                "AudioCaptureHook requires pid or client_dir for fail-closed per-PID routing"
            )

    def preflight(self) -> Tuple[str, int]:
        self._require_target_scope()
        comtypes, _np, sd, AudioUtilities, EDataFlow, _ERole = _ensure_audio_deps()
        self._deps = (comtypes, _np, sd, AudioUtilities, EDataFlow)

        coinit = False
        try:
            comtypes.CoInitialize()
            coinit = True
        except Exception:
            pass

        try:
            def _active(flow: int):
                col = AudioUtilities.GetDeviceEnumerator().EnumAudioEndpoints(flow, 1)
                out = []
                for i in range(col.GetCount()):
                    imm = col.Item(i)
                    out.append((imm.GetId(), AudioUtilities.CreateDevice(imm).FriendlyName, imm))
                return out

            renders = [eid for eid, name, _ in _active(0) if name == CABLE_RENDER_LABEL]
            captures = [eid for eid, name, _ in _active(1) if name == CABLE_CAPTURE_LABEL]
            if len(renders) != 1:
                raise AudioHookError(f"Expected 1 active {CABLE_RENDER_LABEL!r}, found {len(renders)}")
            if len(captures) != 1:
                raise AudioHookError(f"Expected 1 active {CABLE_CAPTURE_LABEL!r}, found {len(captures)}")

            try:
                sd_caps = [
                    d["index"] for d in sd.query_devices()
                    if d["name"] == CABLE_CAPTURE_LABEL
                    and d["max_input_channels"] >= 2
                    and sd.query_hostapis(d["hostapi"])["name"] == "Windows WASAPI"
                ]
            except Exception as exc:
                raise AudioHookError(f"Failed querying audio devices: {exc}") from exc
            if len(sd_caps) != 1:
                raise AudioHookError(
                    f"Expected 1 WASAPI capture device for {CABLE_CAPTURE_LABEL!r}, found {len(sd_caps)}"
                )

            self._cable_render_id = renders[0]
            self._sd_cap_idx = sd_caps[0]
            return renders[0], sd_caps[0]
        finally:
            if coinit:
                try:
                    comtypes.CoUninitialize()
                except Exception:
                    pass

    def _matching_client_pids(self) -> List[int]:
        import psutil

        if self.pid is not None:
            return [self.pid] if psutil.pid_exists(self.pid) else []
        if self.client_dir is None:
            return []
        pids: List[int] = []
        for p in psutil.process_iter(["pid", "exe"]):
            try:
                exe = p.info.get("exe") or ""
                if exe and _is_exe_in_dir(exe, self.client_dir):
                    pids.append(int(p.info["pid"]))
            except (psutil.Error, OSError):
                pass
        return pids

    def _fail_closed(self, reason: str, pids: set[int]) -> None:
        import psutil

        self.stray_session_detected = reason
        log.error("[audio] FAIL-CLOSED: %s", reason)
        for p in pids:
            try:
                psutil.Process(p).kill()
            except psutil.Error:
                pass
        self._stop.set()
        if self.on_fail_closed is not None:
            self.on_fail_closed(reason)

    def start(self) -> None:
        self._require_target_scope()
        _render_id, cap_idx = self.preflight()
        comtypes, np, sd, _AudioUtilities, _EDataFlow = self._deps

        for p in self._matching_client_pids():
            _set_app_render_endpoint(comtypes, p, self._cable_render_id)
            with self._pids_lock:
                if p not in self.routed_pids:
                    self.routed_pids.append(p)

        self.wav_path.parent.mkdir(parents=True, exist_ok=True)
        wav_fp = wave.open(str(self.wav_path), "wb")
        wav_fp.setnchannels(self.channels)
        wav_fp.setsampwidth(2)  # 16-bit PCM
        wav_fp.setframerate(self.samplerate)
        with self._wav_lock:
            self._wav = wav_fp

        def audio_cb(indata, frames, _time_info, _status):
            pcm = np.clip(indata * 32767.0, -32768.0, 32767.0).astype(np.int16)
            with self._wav_lock:
                if self._wav is not None:
                    self._wav.writeframes(pcm.tobytes())
                    self.frames_written += frames

        try:
            stream = sd.InputStream(
                device=cap_idx,
                samplerate=self.samplerate,
                channels=self.channels,
                dtype="float32",
                callback=audio_cb,
            )
            stream.start()
            self._stream = stream
        except (sd.PortAudioError, OSError) as exc:
            with self._wav_lock:
                if self._wav is not None:
                    try:
                        self._wav.close()
                    except Exception:
                        pass
                    self._wav = None
            raise AudioHookError(f"Failed starting WASAPI capture stream: {exc}") from exc

        self._stop.clear()
        self._guard_thread = threading.Thread(target=self._guard_loop, name="capture-replay-audioguard", daemon=True)
        self._guard_thread.start()
        log.info("[audio] VB-CABLE capture started -> %s", self.wav_path)

    def _guard_loop(self) -> None:
        comtypes, _np, _sd, AudioUtilities, _EDataFlow = self._deps
        import psutil
        from pycaw.pycaw import IAudioSessionControl2, IAudioSessionManager2, ISimpleAudioVolume

        coinit = False
        try:
            comtypes.CoInitialize()
            coinit = True
        except Exception:
            pass

        try:
            enum_dev = AudioUtilities.GetDeviceEnumerator()
            mgrs: Dict[str, Tuple[str, object]] = {}
            consecutive_enum_errors = 0

            while not self._stop.is_set():
                pids = set(self._matching_client_pids())
                with self._pids_lock:
                    self.routed_pids = [p for p in self.routed_pids if p in pids]
                    already_routed = set(self.routed_pids)
                for p in pids:
                    if p not in already_routed:
                        try:
                            _set_app_render_endpoint(comtypes, p, self._cable_render_id)
                            with self._pids_lock:
                                if p not in self.routed_pids:
                                    self.routed_pids.append(p)
                            log.info("[audio] routed pid=%d -> %s", p, CABLE_RENDER_LABEL)
                        except Exception as exc:
                            self._fail_closed(f"failed routing pid={p} to VB-CABLE: {exc}", pids)
                            return

                try:
                    col = enum_dev.EnumAudioEndpoints(0, 1)
                    active_ids = set()
                    for i in range(col.GetCount()):
                        imm = col.Item(i)
                        eid = imm.GetId()
                        active_ids.add(eid)
                        if eid not in mgrs:
                            name = AudioUtilities.CreateDevice(imm).FriendlyName
                            mgr = imm.Activate(
                                IAudioSessionManager2._iid_, comtypes.CLSCTX_ALL, None
                            ).QueryInterface(IAudioSessionManager2)
                            mgrs[eid] = (name, mgr)

                    for stale in [eid for eid in mgrs if eid not in active_ids]:
                        del mgrs[stale]

                    if self._cable_render_id not in active_ids:
                        self._fail_closed(f"{CABLE_RENDER_LABEL!r} stopped being active", pids)
                        return

                    if pids:
                        for eid in active_ids:
                            if eid == self._cable_render_id:
                                continue
                            name, mgr = mgrs[eid]
                            se = mgr.GetSessionEnumerator()
                            for idx in range(se.GetCount()):
                                ctrl = se.GetSession(idx).QueryInterface(IAudioSessionControl2)
                                spid = ctrl.GetProcessId()
                                if spid in pids:
                                    try:
                                        ctrl.QueryInterface(ISimpleAudioVolume).SetMute(1, None)
                                    except Exception:
                                        pass
                                    self._fail_closed(
                                        f"pid={spid} rendered to {name!r} instead of VB-CABLE",
                                        pids,
                                    )
                                    return
                    consecutive_enum_errors = 0
                except Exception as exc:
                    consecutive_enum_errors += 1
                    log.warning("[audio] guard enumeration error (%d): %s", consecutive_enum_errors, exc)
                    if consecutive_enum_errors >= 3:
                        self._fail_closed(f"audio guard enumeration failed repeatedly: {exc}", pids)
                        return

                self._stop.wait(0.02)
        finally:
            if coinit:
                try:
                    comtypes.CoUninitialize()
                except Exception:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self._guard_thread is not None:
            self._guard_thread.join(timeout=2.0)
            self._guard_thread = None
        if self._stream is not None:
            try:
                self._stream.stop()
                self._stream.close()
            except Exception:
                pass
            self._stream = None
        with self._wav_lock:
            if self._wav is not None:
                try:
                    self._wav.close()
                except Exception:
                    pass
                self._wav = None
