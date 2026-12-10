"""Keyboard timing checks for the Eyelash Corne on Windows (no extra packages needed).

Commands
  python -I scripts/keylat.py usb
      Reads the keyboard's USB descriptors straight from the Windows USB hub driver:
      bus speed and the polling interval (bInterval) of every interrupt endpoint.

  python -I scripts/keylat.py capture [--seconds 120] [--out capture.csv]
      Logs every keystroke from every keyboard with a QueryPerformanceCounter
      timestamp (sub-microsecond clock), using Raw Input in the background, so you
      can type in Notepad or play while it runs. Stop with Ctrl+C or wait.
      Then prints the analysis below.

  python -I scripts/keylat.py analyze capture.csv
      Re-runs the analysis on a saved capture.

What the analysis measures
  * Transport: which device delivered the keys (the keyboard's USB interface or
    its Bluetooth LE interface). If ZMK keys arrive over Bluetooth while the
    left half is plugged in, the output is stuck on BLE.
  * Chatter: presses shorter than 8 ms, or a key pressed again less than 15 ms
    after it was released. Humans cannot do either, so each one is a bounce.
  * Stuck keys: keys still held at the end, and holds over 1 s with Windows
    auto-repeat (the "repeating keys" symptom).
  * Radio slot grid: key events that pass through a BLE link can only move at
    the link's connection events, so their arrival times sit on a fixed grid.
    The tool finds the grid period P from the spacing between events (Rayleigh
    test). A key then waits 0 to P ms for its slot, P/2 on average. Right-half
    keys cross the split link; left-half keys are the control and should show
    no grid when the left half is on USB.
"""
import argparse
import csv
import ctypes
import math
import os
import random
import re
import signal
import struct
import sys
import time
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

ZMK_VID, ZMK_PID = 0x1D50, 0x615E

# --------------------------------------------------------------------------------------
# Key naming and which half a key comes from (QWERTY base, NUMBER and VALORANT layers)
# --------------------------------------------------------------------------------------
VK_NAMES = {0x08: "BSPC", 0x09: "TAB", 0x0D: "ENTER", 0x10: "SHIFT", 0x11: "CTRL", 0x12: "ALT",
            0x14: "CAPS", 0x1B: "ESC", 0x20: "SPACE", 0x25: "LEFT", 0x26: "UP", 0x27: "RIGHT",
            0x28: "DOWN", 0x5B: "LWIN", 0xBA: ";", 0xBC: ",", 0xBE: ".", 0xBF: "/", 0xDE: "'"}
for _c in range(0x30, 0x3A):
    VK_NAMES[_c] = chr(_c)
for _c in range(0x41, 0x5B):
    VK_NAMES[_c] = chr(_c)

# Esc is left on QWERTY but right on VALORANT, so it counts as neither.
LEFT_VKS = {0x09, 0x20, 0x31, 0x32, 0x33, 0x34, 0x35} | {ord(c) for c in "QWERTASDFGZXCVB"}
RIGHT_VKS = {0x08, 0x0D, 0x25, 0x26, 0x27, 0x28, 0x2E, 0x5B, 0xBA, 0xBC, 0xBE, 0xBF, 0xDE,
             0x30, 0x36, 0x37, 0x38, 0x39} | {ord(c) for c in "YUIOPHJKLNM"}


def key_name(vk, make, e0):
    if vk == 0x10:
        return "RSHIFT" if make == 0x36 else "LSHIFT"
    if vk in (0x11, 0x12):
        return ("R" if e0 else "L") + VK_NAMES[vk]
    return VK_NAMES.get(vk, f"vk{vk:02X}")


def key_side(vk, make, e0):
    if vk == 0x10:
        return "R" if make == 0x36 else "L"
    if vk in (0x11, 0x12):
        return "R" if e0 else "L"
    if vk in LEFT_VKS:
        return "L"
    if vk in RIGHT_VKS:
        return "R"
    return "?"


def device_kind(path):
    p = (path or "").upper()
    zmk = ("1D50" in p and "615E" in p)
    if "00001812-0000-1000-8000-00805F9B34FB" in p or "BTHLE" in p:
        return "ZMK-BLE" if zmk else "other-BLE"
    if zmk:
        return "ZMK-USB"
    if not p:
        return "injected"
    return "other"


# --------------------------------------------------------------------------------------
# USB descriptor check through the hub driver
# --------------------------------------------------------------------------------------
class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_str(cls, s):
        h = s.strip("{}").replace("-", "")
        g = cls()
        g.Data1, g.Data2, g.Data3 = int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16)
        for i in range(8):
            g.Data4[i] = int(h[16 + 2 * i:18 + 2 * i], 16)
        return g


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("ClassGuid", GUID), ("DevInst", wintypes.DWORD),
                ("Reserved", ctypes.c_void_p)]


def usb_check():
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    cfgmgr = ctypes.WinDLL("cfgmgr32")
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.HWND,
                                              wintypes.DWORD]
    setupapi.SetupDiEnumDeviceInfo.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                               ctypes.POINTER(SP_DEVINFO_DATA)]
    setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [ctypes.c_void_p, ctypes.POINTER(SP_DEVINFO_DATA),
                                                     wintypes.LPWSTR, wintypes.DWORD,
                                                     ctypes.POINTER(wintypes.DWORD)]
    setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(SP_DEVINFO_DATA), wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    DIGCF_PRESENT, DIGCF_ALLCLASSES = 0x2, 0x4
    SPDRP_ADDRESS = 0x1C
    hinfo = setupapi.SetupDiGetClassDevsW(None, "USB", None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
    if hinfo in (None, ctypes.c_void_p(-1).value):
        print("SetupDiGetClassDevs failed")
        return 1
    want = f"USB\\VID_{ZMK_VID:04X}&PID_{ZMK_PID:04X}\\"
    found = []
    i = 0
    while True:
        dev = SP_DEVINFO_DATA()
        dev.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
        if not setupapi.SetupDiEnumDeviceInfo(hinfo, i, ctypes.byref(dev)):
            break
        i += 1
        buf = ctypes.create_unicode_buffer(512)
        if not setupapi.SetupDiGetDeviceInstanceIdW(hinfo, ctypes.byref(dev), buf, 512, None):
            continue
        if not buf.value.upper().startswith(want):
            continue
        port = wintypes.DWORD()
        setupapi.SetupDiGetDeviceRegistryPropertyW(hinfo, ctypes.byref(dev), SPDRP_ADDRESS, None,
                                                   ctypes.byref(port), 4, None)
        parent = wintypes.DWORD()
        if cfgmgr.CM_Get_Parent(ctypes.byref(parent), dev.DevInst, 0) != 0:
            continue
        pid = ctypes.create_unicode_buffer(512)
        cfgmgr.CM_Get_Device_IDW(parent, pid, 512, 0)
        found.append((buf.value, port.value, pid.value))
    setupapi.SetupDiDestroyDeviceInfoList(hinfo)

    if not found:
        print(f"No USB device {ZMK_VID:04X}:{ZMK_PID:04X} (ZMK) is connected. Plug the LEFT half in "
              "with a data cable and make sure it is running firmware (not the NICENANO drive).")
        return 1

    hub_guid = GUID.from_str("{f18a0e88-c30c-11d0-8815-00a0c906bed8}")
    speeds = {0: "low speed", 1: "full speed (12 Mbit/s)", 2: "high speed", 3: "super speed"}
    for inst, port, hub_id in found:
        print(f"Device {inst}\n  hub {hub_id}, port {port}")
        size = wintypes.ULONG()
        cfgmgr.CM_Get_Device_Interface_List_SizeW(ctypes.byref(size), ctypes.byref(hub_guid), hub_id, 0)
        lst = ctypes.create_unicode_buffer(max(size.value, 1))
        if cfgmgr.CM_Get_Device_Interface_ListW(ctypes.byref(hub_guid), hub_id, lst, size.value, 0) != 0 \
                or not lst.value:
            print("  could not find the hub interface")
            continue
        h = kernel32.CreateFileW(lst.value, 0x40000000, 0x2, None, 3, 0, None)
        if h in (None, wintypes.HANDLE(-1).value):
            print(f"  could not open the hub (error {ctypes.get_last_error()})")
            continue
        try:
            # IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX: what Windows actually opened.
            out = ctypes.create_string_buffer(35 + 32 * 11)
            struct.pack_into("<I", out, 0, port)
            got = wintypes.DWORD()
            if kernel32.DeviceIoControl(h, 0x220448, out, len(out), out, len(out), ctypes.byref(got), None):
                raw = out.raw
                speed = raw[23]
                npipes = struct.unpack_from("<I", raw, 27)[0]
                print(f"  bus speed: {speeds.get(speed, speed)}; open pipes: {npipes}")
                for k in range(npipes):
                    ep = raw[35 + 11 * k: 35 + 11 * k + 7]
                    kind = ["control", "isochronous", "bulk", "interrupt"][ep[3] & 3]
                    direction = "IN" if ep[2] & 0x80 else "OUT"
                    mps = ep[4] | (ep[5] << 8)
                    print(f"    pipe ep 0x{ep[2]:02x} {kind} {direction} maxpacket={mps} bInterval={ep[6]}")
            else:
                print(f"  connection info ioctl failed ({ctypes.get_last_error()})")

            # IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION: the configuration descriptor.
            req = ctypes.create_string_buffer(12 + 1024)
            struct.pack_into("<IBBHHH", req, 0, port, 0x80, 6, 0x0200, 0, 1024)
            if kernel32.DeviceIoControl(h, 0x220410, req, len(req), req, len(req), ctypes.byref(got), None):
                d = req.raw[12:got.value]
                iface_num = iface_cls = None
                names = {2: "CDC (Studio serial)", 3: "HID", 10: "CDC data"}
                j = 0
                while j + 2 <= len(d) and d[j] >= 2:
                    ln, typ = d[j], d[j + 1]
                    if typ == 4:
                        iface_num, iface_cls = d[j + 2], d[j + 5]
                    elif typ == 5 and (d[j + 3] & 3) == 3 and (d[j + 2] & 0x80):
                        mps = d[j + 4] | (d[j + 5] << 8)
                        print(f"  interface {iface_num} (MI_{iface_num:02X}) "
                              f"{names.get(iface_cls, f'class {iface_cls}')}: interrupt IN ep "
                              f"0x{d[j+2]:02x} maxpacket={mps} bInterval={d[j+6]} "
                              f"=> polled every {d[j+6]} ms at full speed")
                    j += ln
            else:
                print(f"  descriptor ioctl failed ({ctypes.get_last_error()})")
        finally:
            kernel32.CloseHandle(h)
    return 0


# --------------------------------------------------------------------------------------
# Raw Input capture
# --------------------------------------------------------------------------------------
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                             wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HANDLE), ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HANDLE), ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR)]


class RAWINPUTDEVICE(ctypes.Structure):
    _fields_ = [("usUsagePage", wintypes.USHORT), ("usUsage", wintypes.USHORT),
                ("dwFlags", wintypes.DWORD), ("hwndTarget", wintypes.HWND)]


class RAWINPUTHEADER(ctypes.Structure):
    _fields_ = [("dwType", wintypes.DWORD), ("dwSize", wintypes.DWORD), ("hDevice", wintypes.HANDLE),
                ("wParam", wintypes.WPARAM)]


class RAWKEYBOARD(ctypes.Structure):
    _fields_ = [("MakeCode", wintypes.USHORT), ("Flags", wintypes.USHORT), ("Reserved", wintypes.USHORT),
                ("VKey", wintypes.USHORT), ("Message", wintypes.UINT), ("ExtraInformation", wintypes.ULONG)]


class RAWINPUT_KB(ctypes.Structure):
    _fields_ = [("header", RAWINPUTHEADER), ("keyboard", RAWKEYBOARD)]


def capture(seconds, out_path):
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p]
    user32.GetRawInputData.argtypes = [wintypes.HANDLE, wintypes.UINT, ctypes.c_void_p,
                                       ctypes.POINTER(wintypes.UINT), wintypes.UINT]
    user32.GetRawInputDeviceInfoW.argtypes = [wintypes.HANDLE, wintypes.UINT, ctypes.c_void_p,
                                              ctypes.POINTER(wintypes.UINT)]
    user32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p]
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]

    qpf = ctypes.c_int64()
    kernel32.QueryPerformanceFrequency(ctypes.byref(qpf))
    freq = float(qpf.value)
    qpc = ctypes.c_int64()

    # Keep timestamps tight: this thread only wakes on input or the stop timer.
    kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x80)  # HIGH_PRIORITY_CLASS
    kernel32.SetThreadPriority(kernel32.GetCurrentThread(), 2)  # THREAD_PRIORITY_HIGHEST

    names = {}
    rows = []
    stop = {"flag": False}
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__("flag", True))
    kernel32.QueryPerformanceCounter(ctypes.byref(qpc))
    t0 = qpc.value
    deadline = time.monotonic() + seconds
    last_print = [time.monotonic()]

    def dev_name(handle):
        key = handle or 0
        if key not in names:
            if not handle:
                names[key] = ""
            else:
                n = wintypes.UINT(0)
                user32.GetRawInputDeviceInfoW(handle, 0x20000007, None, ctypes.byref(n))
                b = ctypes.create_unicode_buffer(n.value + 1)
                user32.GetRawInputDeviceInfoW(handle, 0x20000007, b, ctypes.byref(n))
                names[key] = b.value
                print(f"  new keyboard device: {device_kind(b.value)}  {b.value}")
        return names[key]

    buf = RAWINPUT_KB()

    def wndproc(hwnd, msg, wparam, lparam):
        if msg == 0x00FF:  # WM_INPUT
            kernel32.QueryPerformanceCounter(ctypes.byref(qpc))
            t = (qpc.value - t0) / freq
            size = wintypes.UINT(ctypes.sizeof(buf))
            n = user32.GetRawInputData(lparam, 0x10000003, ctypes.byref(buf), ctypes.byref(size),
                                       ctypes.sizeof(RAWINPUTHEADER))
            if n != 0xFFFFFFFF and buf.header.dwType == 1:  # RIM_TYPEKEYBOARD
                kb = buf.keyboard
                path = dev_name(buf.header.hDevice)
                rows.append((f"{t:.6f}", device_kind(path), path, kb.VKey, kb.MakeCode,
                             1 if kb.Flags & 2 else 0, 0 if kb.Flags & 1 else 1))
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)
        if msg == 0x0113:  # WM_TIMER
            now = time.monotonic()
            if stop["flag"] or now >= deadline:
                user32.PostQuitMessage(0)
            elif now - last_print[0] >= 10:
                last_print[0] = now
                print(f"  {int(deadline - now):4d} s left, {len(rows)} key events so far")
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    proc = WNDPROC(wndproc)
    hinst = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSW()
    wc.lpfnWndProc = proc
    wc.hInstance = hinst
    wc.lpszClassName = "keylat_sink"
    user32.RegisterClassW(ctypes.byref(wc))
    hwnd = user32.CreateWindowExW(0, "keylat_sink", "keylat", 0, 0, 0, 0, 0, wintypes.HWND(-3), None,
                                  hinst, None)
    rid = RAWINPUTDEVICE(1, 6, 0x00000100, hwnd)  # keyboards, RIDEV_INPUTSINK
    if not user32.RegisterRawInputDevices(ctypes.byref(rid), 1, ctypes.sizeof(rid)):
        print(f"RegisterRawInputDevices failed: {ctypes.get_last_error()}")
        return 1
    user32.SetTimer(hwnd, 1, 200, None)
    print(f"Capturing all keyboards for {seconds} s (Ctrl+C to stop early). "
          "Type or play in any window.")
    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["t_s", "kind", "device", "vkey", "make", "e0", "down"])
        w.writerows(rows)
    print(f"Saved {len(rows)} events to {out_path}")
    return analyze(out_path)


# --------------------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------------------
def rayleigh_scan(times_ms, pmin=0.9, pmax=40.0, max_gap=250.0, max_pairs=8000):
    """Return (best_period, R, n_pairs, R_at) using pairwise spacings, robust to clock drift."""
    times_ms = sorted(times_ms)
    diffs = []
    for i, a in enumerate(times_ms):
        for b in times_ms[i + 1:]:
            d = b - a
            if d > max_gap:
                break
            if d > 0.3:
                diffs.append(d)
    if len(diffs) > max_pairs:
        random.seed(1)
        diffs = random.sample(diffs, max_pairs)
    n = len(diffs)
    if n < 30:
        return None, 0.0, n, lambda p: 0.0

    def R(p):
        c = s = 0.0
        w = 2 * math.pi / p
        for d in diffs:
            c += math.cos(w * d)
            s += math.sin(w * d)
        return math.hypot(c, s) / n

    # A peak of R(P) is about P^2 / max_gap wide, so step in proportion to P^2:
    # fine near 1 ms (USB polling) and coarser near 40 ms.
    def step_at(p):
        return p * p / (8.0 * max_gap)

    periods = []
    p = pmin
    while p <= pmax:
        periods.append(p)
        p += step_at(p)
    rs = [R(p) for p in periods]
    rmax = max(rs)
    # Local maxima of R(P). Sub-multiples of the true period also score high (3.75 for
    # a 7.5 grid, 4/2/1 for an 8 ms poll), so the fundamental is the longest-period
    # peak that scores close to the best one. Then refine to the top of that peak.
    floor = max(0.8 * rmax, 0.5)
    peaks = [i for i in range(1, len(rs) - 1)
             if rs[i] >= rs[i - 1] and rs[i] >= rs[i + 1] and rs[i] >= floor]
    i0 = max(peaks) if peaks else rs.index(rmax)
    p0, st = periods[i0], step_at(periods[i0])
    best = max((R(p0 + k * st / 10), p0 + k * st / 10) for k in range(-20, 21))
    return best[1], best[0], n, R


def analyze(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            rows.append((float(r["t_s"]), r["kind"], r["device"], int(r["vkey"]), int(r["make"]),
                         int(r["e0"]), int(r["down"])))
    if not rows:
        print("No key events captured.")
        return 1
    print("\n=== Transport ===")
    kinds = {}
    for r in rows:
        kinds[r[1]] = kinds.get(r[1], 0) + 1
    for k, v in sorted(kinds.items(), key=lambda x: -x[1]):
        print(f"  {k:10} {v:6d} events")
    if kinds.get("ZMK-BLE") and kinds.get("ZMK-USB"):
        print("  NOTE: ZMK keys arrived over BOTH USB and Bluetooth in this capture.")
    elif kinds.get("ZMK-BLE"):
        print("  ZMK keys arrived over Bluetooth. If the left half was plugged in, the output is "
              "stuck on BLE (press &out OUT_USB, or flash settings_reset).")
    elif kinds.get("ZMK-USB"):
        print("  ZMK keys arrived over USB.")

    def source(kind, dev):
        if kind.startswith("ZMK"):
            return kind
        m = re.search(r"VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?(&COL[0-9A-F]{2})?", dev.upper())
        return f"{kind} {m.group(0) if m else dev[-40:]}"

    # One pass: drop Windows auto-repeats (a key-down while the key is already down),
    # keep real press and release edges, and collect chatter and hold statistics.
    print("\n=== Chatter, stuck keys, auto-repeat ===")
    state = {}  # (source, key) -> [press_t, repeats]
    last_release = {}
    chatter = []
    short = []
    typed = []
    long_holds = []
    presses = {}
    edges = []  # (t, source, side) for real edges only
    for t, kind, dev, vk, make, e0, down in rows:
        if kind == "injected":
            continue
        src = source(kind, dev)
        k = (src, key_name(vk, make, e0))
        if down:
            if k in state:
                state[k][1] += 1
                continue
            presses[src] = presses.get(src, 0) + 1
            gap = t - last_release.get(k, -1e9)
            if gap < 0.015:
                chatter.append(f"{k[1]} re-pressed {gap*1000:.1f} ms after release at t={t:.3f}s ({src})")
            state[k] = [t, 0]
        else:
            if k not in state:
                continue
            t_press, reps = state.pop(k)
            held = t - t_press
            if held < 0.008:
                short.append((t_press, k[1], held, src))
            if held > 1.0:
                long_holds.append((k[1], held, reps, t_press, src))
            last_release[k] = t
        edges.append((t, src, key_side(vk, make, e0)))
    # A run of very short presses on different keys at a steady cadence is text typed
    # by a macro or by software (one key per poll), not bounce. Isolated ones are chatter.
    short.sort()
    run = []
    for item in short + [(float("inf"), "", 0.0, "")]:
        if run and item[0] - run[-1][0] > 0.1:
            if len(run) >= 4:
                typed.append(f"{len(run)} keys from t={run[0][0]:.3f}s, one every "
                             f"{(run[-1][0] - run[0][0]) / (len(run) - 1) * 1000:.1f} ms ({run[0][3]})")
            else:
                chatter += [f"{n} held only {h*1000:.1f} ms at t={tp:.3f}s ({s})" for tp, n, h, s in run]
            run = []
        run.append(item)
    for src, n in sorted(presses.items()):
        print(f"  key presses from {src}: {n}")
    if typed:
        print(f"  machine-typed bursts (macro or software typing, not chatter): {len(typed)}")
        for b in typed[:10]:
            print("    " + b)
    print(f"  chatter events: {len(chatter)}")
    for c in chatter[:30]:
        print("    " + c)
    print(f"  holds over 1 s: {len(long_holds)}")
    for name, held, reps, tp, kind in long_holds[:20]:
        print(f"    {name} held {held:.2f} s from t={tp:.2f}s, Windows auto-repeats: {reps} ({kind})")
    if state:
        print("  STILL DOWN at end of capture (stuck unless you were holding them):")
        for (kind, name), (tp, reps) in state.items():
            print(f"    {name} since t={tp:.2f}s, auto-repeats {reps} ({kind})")

    print("\n=== Arrival grid of real press/release edges (auto-repeats excluded) ===")
    groups = {}
    for t, src, side in edges:
        if src.startswith("ZMK"):
            if side == "?":
                continue
            label = f"{src} {'left' if side == 'L' else 'right'}-half keys"
        else:
            label = src
        groups.setdefault(label, []).append(t * 1000.0)
    for label, ts in sorted(groups.items()):
        period, r, n, R = rayleigh_scan(ts)
        if period is None:
            print(f"  {label}: not enough events ({len(ts)}); type more")
            continue
        z = n * r * r
        # Ordinary typing rhythm alone reaches R of about 0.25 at long periods, while
        # events that really sit on a polling or radio grid score well above 0.5.
        verdict = "GRID" if (r > 0.5 and z > 30) else "no grid above 0.9 ms"
        print(f"  {label}: {len(ts)} events, {n} spacings, best period {period:.3f} ms "
              f"R={r:.2f} (z={z:.0f}), R at 1 ms={R(1.0):.2f}, R at 7.5 ms={R(7.5):.2f} -> {verdict}")
        if verdict == "GRID":
            print(f"      keys from here wait 0 to {period:.1f} ms for their slot, "
                  f"{period/2:.1f} ms on average")
    return 0


def main():
    global ZMK_VID, ZMK_PID
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("usb")
    u.add_argument("--vid", default=f"{ZMK_VID:04X}", help="hex vendor id (default ZMK 1D50)")
    u.add_argument("--pid", default=f"{ZMK_PID:04X}", help="hex product id (default ZMK 615E)")
    c = sub.add_parser("capture")
    c.add_argument("--seconds", type=int, default=120)
    c.add_argument("--out", default=os.path.join(os.getcwd(), f"keylat-{time.strftime('%Y%m%d-%H%M%S')}.csv"))
    a = sub.add_parser("analyze")
    a.add_argument("csv")
    args = ap.parse_args()
    if args.cmd == "usb":
        ZMK_VID, ZMK_PID = int(args.vid, 16), int(args.pid, 16)
        return usb_check()
    if args.cmd == "capture":
        return capture(args.seconds, args.out)
    return analyze(args.csv)


if __name__ == "__main__":
    sys.exit(main())
