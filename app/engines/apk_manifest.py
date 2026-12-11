"""Android Binary XML (AXML / RES_XML_TYPE 0x0003) AndroidManifest.xml reconstructor from intact resources.arsc + classes*.dex."""

from __future__ import annotations

import os
import re
import struct
from typing import Any


# Standard Android R.attr resource IDs (must stay sorted ascending by ID in AXML resource map!)
_ANDROID_ATTR_IDS: list[tuple[str, int]] = [
    ("theme", 0x01010000),
    ("label", 0x01010001),
    ("icon", 0x01010002),
    ("name", 0x01010003),
    ("exported", 0x01010010),
    ("authorities", 0x01010018),
    ("minSdkVersion", 0x0101020C),
    ("versionCode", 0x0101021B),
    ("versionName", 0x0101021C),
    ("targetSdkVersion", 0x01010270),
    ("allowBackup", 0x01010280),
    ("extractNativeLibs", 0x010104EA),
]

_ANDROID_NS = "http://schemas.android.com/apk/res/android"

_SAFE_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.CHANGE_WIFI_STATE",
    "android.permission.WAKE_LOCK",
    "android.permission.VIBRATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.BLUETOOTH",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MODIFY_AUDIO_SETTINGS",
    "android.permission.NFC",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
}

_APP_BASES = {
    "android.app.Application",
    "androidx.multidex.MultiDexApplication",
    "android.support.multidex.MultiDexApplication",
}
_ACTIVITY_BASES = {
    "android.app.Activity",
    "android.app.ListActivity",
    "android.app.NativeActivity",
    "android.app.TabActivity",
    "androidx.activity.ComponentActivity",
    "androidx.fragment.app.FragmentActivity",
    "androidx.appcompat.app.AppCompatActivity",
    "android.support.v4.app.FragmentActivity",
    "android.support.v7.app.AppCompatActivity",
    "com.unity3d.player.UnityPlayerActivity",
    "io.flutter.embedding.android.FlutterActivity",
    "com.facebook.react.ReactActivity",
}
_SERVICE_BASES = {
    "android.app.Service",
    "android.app.IntentService",
    "android.app.job.JobService",
    "android.net.VpnService",
    "androidx.core.app.JobIntentService",
    "com.google.firebase.messaging.FirebaseMessagingService",
}
_RECEIVER_BASES = {
    "android.content.BroadcastReceiver",
    "android.appwidget.AppWidgetProvider",
}
_PROVIDER_BASES = {
    "android.content.ContentProvider",
    "androidx.core.content.FileProvider",
}


# ---------------------------------------------------------------------------
# 1. Android ResStringPool & resources.arsc Parser
# ---------------------------------------------------------------------------

def _parse_res_string_pool(buf: bytes, offset: int) -> list[str]:
    """Parse an Android RES_STRING_POOL_TYPE (0x0001) chunk starting at offset."""
    if offset + 28 > len(buf):
        return []
    ctype, hdr_sz, chunk_sz = struct.unpack_from("<HHI", buf, offset)
    if ctype != 0x0001 or chunk_sz < 28 or offset + chunk_sz > len(buf):
        return []
    str_cnt, _style_cnt, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", buf, offset + 8)
    is_utf8 = bool(flags & (1 << 8))
    if str_cnt > 2_000_000:
        return []
    offsets_base = offset + hdr_sz
    data_base = offset + strings_start
    end_limit = offset + chunk_sz
    out: list[str] = []
    for i in range(str_cnt):
        if offsets_base + (i + 1) * 4 > end_limit:
            break
        s_off = struct.unpack_from("<I", buf, offsets_base + i * 4)[0]
        p = data_base + s_off
        if p >= end_limit:
            out.append("")
            continue
        if is_utf8:
            # 1 or 2 byte UTF-16 length
            if p >= end_limit:
                out.append("")
                continue
            b0 = buf[p]
            p += 2 if (b0 & 0x80) else 1
            if p >= end_limit:
                out.append("")
                continue
            # 1 or 2 byte UTF-8 byte length
            u0 = buf[p]
            if u0 & 0x80:
                if p + 1 >= end_limit:
                    out.append("")
                    continue
                blen = ((u0 & 0x7F) << 8) | buf[p + 1]
                p += 2
            else:
                blen = u0
                p += 1
            raw = buf[p : min(end_limit, p + blen)]
            out.append(raw.decode("utf-8", errors="replace"))
        else:
            if p + 2 > end_limit:
                out.append("")
                continue
            u0 = struct.unpack_from("<H", buf, p)[0]
            if u0 & 0x8000:
                if p + 4 > end_limit:
                    out.append("")
                    continue
                u1 = struct.unpack_from("<H", buf, p + 2)[0]
                clen = ((u0 & 0x7FFF) << 16) | u1
                p += 4
            else:
                clen = u0
                p += 2
            raw = buf[p : min(end_limit, p + clen * 2)]
            out.append(raw.decode("utf-16le", errors="replace"))
    return out


def parse_resources_arsc(arsc_bytes: bytes) -> dict[str, Any]:
    """Extract package name and key resource IDs (app_name, ic_launcher, AppTheme) from intact resources.arsc."""
    result: dict[str, Any] = {
        "package": "",
        "pkg_id": 0x7F,
        "label_res_id": None,
        "icon_res_id": None,
        "theme_res_id": None,
    }
    if len(arsc_bytes) < 12:
        return result
    ctype, hdr_sz, total_sz = struct.unpack_from("<HHI", arsc_bytes, 0)
    if ctype != 0x0002 or hdr_sz < 12:
        return result

    pos = hdr_sz
    end = min(len(arsc_bytes), total_sz)
    while pos + 8 <= end:
        sub_type, sub_hdr_sz, sub_sz = struct.unpack_from("<HHI", arsc_bytes, pos)
        if sub_sz < 8 or pos + sub_sz > end:
            break
        if sub_type == 0x0200 and sub_sz >= 288:  # RES_TABLE_PACKAGE_TYPE
            pkg_id = struct.unpack_from("<I", arsc_bytes, pos + 8)[0]
            raw_name = arsc_bytes[pos + 12 : pos + 268]
            pkg_name = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
            if pkg_name and "." in pkg_name:
                result["package"] = pkg_name
                result["pkg_id"] = pkg_id

                type_str_off = struct.unpack_from("<I", arsc_bytes, pos + 268)[0]
                key_str_off = struct.unpack_from("<I", arsc_bytes, pos + 276)[0]
                type_strings = _parse_res_string_pool(arsc_bytes, pos + type_str_off) if type_str_off else []
                key_strings = _parse_res_string_pool(arsc_bytes, pos + key_str_off) if key_str_off else []

                # Walk sub-chunks inside package to collect resource IDs
                p2 = pos + sub_hdr_sz
                pkg_end = pos + sub_sz
                label_pri = 99
                icon_pri = 99
                theme_pri = 99
                label_names = ("app_name", "application_name", "app_label", "app_title")
                icon_names = ("ic_launcher", "ic_launcher_round", "app_icon", "icon", "ic_app_icon")
                theme_names = ("AppTheme", "Theme.App", "MainTheme", "LauncherTheme")

                while p2 + 8 <= pkg_end:
                    t2, h2, s2 = struct.unpack_from("<HHI", arsc_bytes, p2)
                    if s2 < 8 or p2 + s2 > pkg_end:
                        break
                    if t2 == 0x0201 and h2 >= 20 and s2 >= h2:  # RES_TABLE_TYPE_TYPE
                        type_id = arsc_bytes[p2 + 8]
                        entry_cnt = struct.unpack_from("<I", arsc_bytes, p2 + 12)[0]
                        entries_start = struct.unpack_from("<I", arsc_bytes, p2 + 16)[0]
                        type_name = type_strings[type_id - 1] if 0 < type_id <= len(type_strings) else ""
                        if type_name in ("string", "mipmap", "drawable", "style") and entry_cnt <= 200_000:
                            offs_base = p2 + h2
                            ent_base = p2 + entries_start
                            for eidx in range(entry_cnt):
                                if offs_base + (eidx + 1) * 4 > pkg_end:
                                    break
                                eoff = struct.unpack_from("<I", arsc_bytes, offs_base + eidx * 4)[0]
                                if eoff == 0xFFFFFFFF:
                                    continue
                                ep = ent_base + eoff
                                if ep + 8 > pkg_end:
                                    continue
                                key_idx = struct.unpack_from("<I", arsc_bytes, ep + 4)[0]
                                if key_idx >= len(key_strings):
                                    continue
                                kname = key_strings[key_idx]
                                res_id = ((pkg_id & 0xFF) << 24) | ((type_id & 0xFF) << 16) | (eidx & 0xFFFF)
                                if type_name == "string" and kname in label_names:
                                    pri = label_names.index(kname)
                                    if pri < label_pri:
                                        label_pri = pri
                                        result["label_res_id"] = res_id
                                elif type_name in ("mipmap", "drawable") and kname in icon_names:
                                    pri = icon_names.index(kname) + (0 if type_name == "mipmap" else 10)
                                    if pri < icon_pri:
                                        icon_pri = pri
                                        result["icon_res_id"] = res_id
                                elif type_name == "style" and kname in theme_names:
                                    pri = theme_names.index(kname)
                                    if pri < theme_pri:
                                        theme_pri = pri
                                        result["theme_res_id"] = res_id
                    p2 += s2
                break
        pos += sub_sz

    return result


# ---------------------------------------------------------------------------
# 2. DEX Class Hierarchy & Permission Extractor
# ---------------------------------------------------------------------------

def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    end = len(buf)
    while pos < end and shift < 35:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def _desc_to_java(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


def parse_dex_metadata(dex_blobs: list[bytes], package_hint: str = "") -> dict[str, Any]:
    """Extract Application, Activities, Services, Receivers, Providers, and Permissions from surviving classes*.dex."""
    super_map: dict[str, str] = {}
    concrete_classes: set[str] = set()
    permissions: set[str] = set()
    package_candidates: dict[str, int] = {}

    for dex in dex_blobs:
        if len(dex) < 112 or not dex.startswith(b"dex\n"):
            continue
        str_cnt, str_off = struct.unpack_from("<II", dex, 56)
        type_cnt, type_off = struct.unpack_from("<II", dex, 64)
        cls_cnt, cls_off = struct.unpack_from("<II", dex, 96)
        if str_off + str_cnt * 4 > len(dex) or type_off + type_cnt * 4 > len(dex) or cls_off + cls_cnt * 32 > len(dex):
            continue

        # Cache decoded strings lazily on demand + scan permission strings
        str_cache: dict[int, str] = {}

        def _get_str(idx: int) -> str:
            if idx in str_cache:
                return str_cache[idx]
            if idx < 0 or idx >= str_cnt:
                return ""
            data_off = struct.unpack_from("<I", dex, str_off + idx * 4)[0]
            if data_off >= len(dex):
                return ""
            _, p = _read_uleb128(dex, data_off)
            nul = dex.find(b"\x00", p, min(len(dex), p + 4096))
            raw = dex[p : nul if nul != -1 else min(len(dex), p + 256)]
            s = raw.decode("utf-8", errors="replace")
            str_cache[idx] = s
            return s

        def _get_type(tidx: int) -> str:
            if tidx < 0 or tidx >= type_cnt:
                return ""
            sidx = struct.unpack_from("<I", dex, type_off + tidx * 4)[0]
            return _desc_to_java(_get_str(sidx))

        # Fast regex scan for standard android.permission.* strings in DEX data section
        for pm in re.finditer(rb"android\.permission\.[A-Z0-9_]{3,40}", dex):
            pstr = pm.group(0).decode("ascii", errors="ignore")
            if pstr in _SAFE_PERMISSIONS:
                permissions.add(pstr)

        for i in range(cls_cnt):
            base = cls_off + i * 32
            c_idx, acc_flags, sup_idx = struct.unpack_from("<III", dex, base)
            cname = _get_type(c_idx)
            if not cname or "." not in cname:
                continue
            sup_name = _get_type(sup_idx) if sup_idx != 0xFFFFFFFF else ""
            if sup_name:
                super_map[cname] = sup_name
            # Concrete non-interface non-abstract class
            if not (acc_flags & (0x0200 | 0x0400 | 0x1000)):
                concrete_classes.add(cname)
            if cname.endswith(".BuildConfig") and "$" not in cname:
                pkg = cname[: -len(".BuildConfig")]
                if not pkg.startswith(("androidx.", "android.", "com.google.", "kotlin.", "kotlinx.")):
                    package_candidates[pkg] = package_candidates.get(pkg, 0) + 10

    def _inherits_from(cname: str, target_bases: set[str]) -> bool:
        cur = cname
        seen = set()
        for _ in range(12):
            sup = super_map.get(cur)
            if not sup or sup in seen:
                return False
            if sup in target_bases:
                return True
            seen.add(sup)
            cur = sup
        return False

    pkg = package_hint.strip()
    if not pkg and package_candidates:
        pkg = max(package_candidates.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]

    pkg_parts = pkg.split(".") if pkg else []
    pkg_prefix = ".".join(pkg_parts[:2]) + "." if len(pkg_parts) >= 2 else (pkg + "." if pkg else "")

    def _is_app_class(c: str) -> bool:
        if "$" in c:
            return False
        if pkg_prefix and c.startswith(pkg_prefix):
            return True
        return False

    applications: list[str] = []
    activities: list[str] = []
    services: list[str] = []
    receivers: list[str] = []
    providers: list[str] = []

    for c in sorted(concrete_classes):
        if "$" in c:
            continue
        if _inherits_from(c, _APP_BASES):
            applications.append(c)
        elif _inherits_from(c, _ACTIVITY_BASES):
            activities.append(c)
        elif _inherits_from(c, _SERVICE_BASES):
            services.append(c)
        elif _inherits_from(c, _RECEIVER_BASES):
            receivers.append(c)
        elif _inherits_from(c, _PROVIDER_BASES):
            providers.append(c)

    # Filter to app-owned classes first (fall back to non-library classes if obfuscated/repackaged)
    lib_prefixes = ("androidx.", "android.support.", "com.google.android.gms.", "com.google.firebase.", "com.facebook.")

    def _filter_own(lst: list[str], limit: int) -> list[str]:
        own = [c for c in lst if _is_app_class(c)]
        if own:
            return own[:limit]
        non_lib = [c for c in lst if not c.startswith(lib_prefixes)]
        return non_lib[:limit]

    own_apps = _filter_own(applications, 3)
    own_acts = _filter_own(activities, 40)
    own_svcs = _filter_own(services, 20)
    own_rcvs = _filter_own(receivers, 20)
    own_prvs = _filter_own(providers, 10)

    # Pick launcher activity by priority heuristic
    launcher_activity = ""
    if own_acts:
        def _launcher_score(cls_name: str) -> tuple[int, int, str]:
            short = cls_name.rsplit(".", 1)[-1].lower()
            score = 50
            if short in ("splashactivity", "launcheractivity", "mainactivity", "startactivity"):
                score = 0
            elif "splash" in short or "launcher" in short:
                score = 5
            elif "main" in short or "start" in short or "home" in short or "entry" in short:
                score = 10
            elif "unityplayer" in short or "flutter" in short or "appactivity" in short:
                score = 12
            if pkg and cls_name.startswith(pkg + "."):
                score -= 3
            return (score, cls_name.count("."), cls_name)

        launcher_activity = min(own_acts, key=_launcher_score)
    elif activities:
        launcher_activity = activities[0]
        own_acts = [launcher_activity]

    # Always include INTERNET if app has network libraries or no permissions detected
    permissions.add("android.permission.INTERNET")
    permissions.add("android.permission.ACCESS_NETWORK_STATE")

    return {
        "package": pkg,
        "application_class": own_apps[0] if own_apps else "",
        "launcher_activity": launcher_activity,
        "activities": own_acts,
        "services": own_svcs,
        "receivers": own_rcvs,
        "providers": own_prvs,
        "permissions": sorted(permissions)[:32],
    }


# ---------------------------------------------------------------------------
# 3. Android Binary XML (RES_XML_TYPE 0x0003) Encoder & Self-Verifier
# ---------------------------------------------------------------------------

class _AxmlBuilder:
    """Spec-compliant Android Binary XML (AXML) encoder matching AOSP ResourceTypes.h."""

    TYPE_REFERENCE = 0x01
    TYPE_STRING = 0x03
    TYPE_INT_DEC = 0x10
    TYPE_INT_BOOLEAN = 0x12

    def __init__(self) -> None:
        self._strings: list[str] = []
        self._str_to_idx: dict[str, int] = {}
        self._res_ids: list[int] = []
        # Reserve indices 0..N-1 strictly for android: attributes matching RES_XML_RESOURCE_MAP_TYPE
        for attr_name, res_id in _ANDROID_ATTR_IDS:
            self._str_to_idx[attr_name] = len(self._strings)
            self._strings.append(attr_name)
            self._res_ids.append(res_id)
        self._attr_id_map = dict(_ANDROID_ATTR_IDS)
        self._events = bytearray()
        self._line = 1

    def intern(self, s: str) -> int:
        if s in self._str_to_idx:
            return self._str_to_idx[s]
        idx = len(self._strings)
        self._str_to_idx[s] = idx
        self._strings.append(s)
        return idx

    def start_namespace(self, prefix: str, uri: str) -> None:
        self._line += 1
        p_idx = self.intern(prefix)
        u_idx = self.intern(uri)
        self._events.extend(struct.pack("<HHIiiii", 0x0100, 16, 24, self._line, -1, p_idx, u_idx))

    def end_namespace(self, prefix: str, uri: str) -> None:
        self._line += 1
        p_idx = self.intern(prefix)
        u_idx = self.intern(uri)
        self._events.extend(struct.pack("<HHIiiii", 0x0101, 16, 24, self._line, -1, p_idx, u_idx))

    def start_element(self, tag: str, attrs: list[tuple[str | None, str, int, Any]]) -> None:
        """Emit RES_XML_START_ELEMENT_TYPE (0x0102).

        Each attr tuple is (ns_uri_or_None, attr_name, data_type, value).
        Attributes are sorted by (android_res_id, name) to match aapt2 output strictly.
        """
        self._line += 1
        tag_idx = self.intern(tag)

        def _sort_key(a: tuple[str | None, str, int, Any]) -> tuple[int, int, str]:
            ns, name, _, _ = a
            if ns == _ANDROID_NS and name in self._attr_id_map:
                return (0, self._attr_id_map[name], name)
            return (1, 0xFFFFFFFF, name)

        sorted_attrs = sorted(attrs, key=_sort_key)
        attr_bytes = bytearray()
        for ns, name, dtype, val in sorted_attrs:
            ns_idx = self.intern(ns) if ns else -1
            name_idx = self.intern(name)
            if dtype == self.TYPE_STRING:
                s_idx = self.intern(str(val))
                raw_val = s_idx
                data_u32 = s_idx
            elif dtype == self.TYPE_INT_BOOLEAN:
                raw_val = -1
                data_u32 = 0xFFFFFFFF if val else 0
            else:
                raw_val = -1
                data_u32 = int(val) & 0xFFFFFFFF
            attr_bytes.extend(struct.pack("<iiiHBBI", ns_idx, name_idx, raw_val, 8, 0, dtype, data_u32))

        chunk_sz = 36 + len(attr_bytes)
        self._events.extend(
            struct.pack(
                "<HHIiiiiHHHHHH",
                0x0102,
                16,
                chunk_sz,
                self._line,
                -1,
                -1,
                tag_idx,
                20,
                20,
                len(sorted_attrs),
                0,
                0,
                0,
            )
        )
        self._events.extend(attr_bytes)

    def end_element(self, tag: str) -> None:
        self._line += 1
        tag_idx = self.intern(tag)
        self._events.extend(struct.pack("<HHIiiii", 0x0103, 16, 24, self._line, -1, -1, tag_idx))

    def _build_string_pool(self) -> bytes:
        offsets = bytearray()
        data = bytearray()
        for s in self._strings:
            offsets.extend(struct.pack("<I", len(data)))
            u16 = s.encode("utf-16le")
            clen = len(u16) // 2
            if clen >= 0x8000:
                data.extend(struct.pack("<HH", 0x8000 | (clen >> 16), clen & 0xFFFF))
            else:
                data.extend(struct.pack("<H", clen))
            data.extend(u16)
            data.extend(b"\x00\x00")
        while len(data) % 4 != 0:
            data.append(0)
        hdr_sz = 28
        strings_start = hdr_sz + len(offsets)
        chunk_sz = strings_start + len(data)
        hdr = struct.pack("<HHIIIIII", 0x0001, hdr_sz, chunk_sz, len(self._strings), 0, 0, strings_start, 0)
        return hdr + bytes(offsets) + bytes(data)

    def _build_resource_map(self) -> bytes:
        chunk_sz = 8 + len(self._res_ids) * 4
        hdr = struct.pack("<HHI", 0x0180, 8, chunk_sz)
        return hdr + struct.pack(f"<{len(self._res_ids)}I", *self._res_ids)

    def build(self) -> bytes:
        body = self._build_string_pool() + self._build_resource_map() + bytes(self._events)
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def verify_binary_axml(axml_bytes: bytes) -> dict[str, Any]:
    """Read-back structural parser verifying generated Android Binary XML (RES_XML_TYPE 0x0003)."""
    if len(axml_bytes) < 16:
        raise ValueError("AXML too short")
    ctype, hdr_sz, total_sz = struct.unpack_from("<HHI", axml_bytes, 0)
    if ctype != 0x0003 or hdr_sz != 8 or total_sz != len(axml_bytes):
        raise ValueError(f"Invalid AXML root header (type=0x{ctype:04x}, sz={total_sz} vs {len(axml_bytes)})")

    pos = hdr_sz
    strings: list[str] = []
    res_map_cnt = 0
    open_tags: list[str] = []
    pkg_name = ""
    has_app = False
    has_main_activity = False

    while pos + 8 <= total_sz:
        t, h, s = struct.unpack_from("<HHI", axml_bytes, pos)
        if s < 8 or pos + s > total_sz:
            raise ValueError(f"Truncated AXML chunk at {pos}")
        if t == 0x0001:
            strings = _parse_res_string_pool(axml_bytes, pos)
        elif t == 0x0180:
            res_map_cnt = (s - h) // 4
        elif t == 0x0102:  # START_ELEMENT
            name_idx = struct.unpack_from("<i", axml_bytes, pos + 20)[0]
            attr_cnt = struct.unpack_from("<H", axml_bytes, pos + 28)[0]
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            open_tags.append(tag)
            if tag == "application":
                has_app = True
            for i in range(attr_cnt):
                ab = pos + 36 + i * 20
                _ans, aname_i, _araw, _vsz, _v0, vtype, vdata = struct.unpack_from("<iiiHBBI", axml_bytes, ab)
                aname = strings[aname_i] if 0 <= aname_i < len(strings) else ""
                if tag == "manifest" and aname == "package" and vtype == 0x03 and vdata < len(strings):
                    pkg_name = strings[vdata]
                if tag == "action" and aname == "name" and vtype == 0x03 and vdata < len(strings):
                    if strings[vdata] == "android.intent.action.MAIN":
                        has_main_activity = True
        elif t == 0x0103:  # END_ELEMENT
            name_idx = struct.unpack_from("<i", axml_bytes, pos + 20)[0]
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if not open_tags or open_tags[-1] != tag:
                raise ValueError(f"Unbalanced AXML end tag: {tag}")
            open_tags.pop()
        pos += s

    if open_tags:
        raise ValueError(f"Unclosed AXML tags: {open_tags}")
    if not pkg_name or not has_app or not has_main_activity:
        raise ValueError(f"Incomplete AXML manifest (pkg={pkg_name!r}, app={has_app}, main={has_main_activity})")
    return {
        "ok": True,
        "package": pkg_name,
        "strings": len(strings),
        "res_map": res_map_cnt,
    }


def reconstruct_android_manifest_axml(
    arsc_bytes: bytes,
    dex_blobs: list[bytes],
    *,
    orig_filename: str = "",
    has_native_libs: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Reconstruct a spec-compliant Binary AndroidManifest.xml from intact resources.arsc + classes*.dex."""
    arsc_meta = parse_resources_arsc(arsc_bytes)
    dex_meta = parse_dex_metadata(dex_blobs, package_hint=arsc_meta.get("package", ""))

    pkg = arsc_meta.get("package") or dex_meta.get("package") or ""
    if not pkg or "." not in pkg:
        raise ValueError("resources.arsc 및 classes.dex에서 유효한 Android 패키지명을 추출하지 못했습니다.")

    launcher = dex_meta.get("launcher_activity", "")
    if not launcher:
        raise ValueError(f"패키지 '{pkg}'의 classes.dex에서 실행 가능한 Activity 클래스를 찾지 못했습니다.")

    # Infer version name hint from APK filename if present (e.g. 'App_v2.3.1.apk')
    ver_name = "1.0"
    ver_code = 1
    if orig_filename:
        m = re.search(r"v?(\d+(?:\.\d+){1,3})", os.path.basename(orig_filename))
        if m:
            ver_name = m.group(1)
            parts = [int(x) for x in ver_name.split(".")[:3]]
            ver_code = max(1, sum(p * (100 ** (len(parts) - 1 - idx)) for idx, p in enumerate(parts)))

    b = _AxmlBuilder()
    b.start_namespace("android", _ANDROID_NS)

    b.start_element(
        "manifest",
        [
            (_ANDROID_NS, "versionCode", b.TYPE_INT_DEC, ver_code),
            (_ANDROID_NS, "versionName", b.TYPE_STRING, ver_name),
            (None, "package", b.TYPE_STRING, pkg),
        ],
    )

    b.start_element(
        "uses-sdk",
        [
            (_ANDROID_NS, "minSdkVersion", b.TYPE_INT_DEC, 21),
            (_ANDROID_NS, "targetSdkVersion", b.TYPE_INT_DEC, 33),
        ],
    )
    b.end_element("uses-sdk")

    for perm in dex_meta.get("permissions", []):
        b.start_element("uses-permission", [(_ANDROID_NS, "name", b.TYPE_STRING, perm)])
        b.end_element("uses-permission")

    app_attrs: list[tuple[str | None, str, int, Any]] = [
        (_ANDROID_NS, "allowBackup", b.TYPE_INT_BOOLEAN, True),
    ]
    if has_native_libs:
        app_attrs.append((_ANDROID_NS, "extractNativeLibs", b.TYPE_INT_BOOLEAN, True))
    if arsc_meta.get("label_res_id") is not None:
        app_attrs.append((_ANDROID_NS, "label", b.TYPE_REFERENCE, arsc_meta["label_res_id"]))
    else:
        app_attrs.append((_ANDROID_NS, "label", b.TYPE_STRING, pkg.rsplit(".", 1)[-1]))
    if arsc_meta.get("icon_res_id") is not None:
        app_attrs.append((_ANDROID_NS, "icon", b.TYPE_REFERENCE, arsc_meta["icon_res_id"]))
    if arsc_meta.get("theme_res_id") is not None:
        app_attrs.append((_ANDROID_NS, "theme", b.TYPE_REFERENCE, arsc_meta["theme_res_id"]))
    if dex_meta.get("application_class"):
        app_attrs.append((_ANDROID_NS, "name", b.TYPE_STRING, dex_meta["application_class"]))

    b.start_element("application", app_attrs)

    # Emit launcher activity first with MAIN + LAUNCHER intent-filter and android:exported="true" (Android 12+ required!)
    b.start_element(
        "activity",
        [
            (_ANDROID_NS, "name", b.TYPE_STRING, launcher),
            (_ANDROID_NS, "exported", b.TYPE_INT_BOOLEAN, True),
        ],
    )
    b.start_element("intent-filter", [])
    b.start_element("action", [(_ANDROID_NS, "name", b.TYPE_STRING, "android.intent.action.MAIN")])
    b.end_element("action")
    b.start_element("category", [(_ANDROID_NS, "name", b.TYPE_STRING, "android.intent.category.LAUNCHER")])
    b.end_element("category")
    b.end_element("intent-filter")
    b.end_element("activity")

    for act in dex_meta.get("activities", []):
        if act == launcher:
            continue
        b.start_element(
            "activity",
            [
                (_ANDROID_NS, "name", b.TYPE_STRING, act),
                (_ANDROID_NS, "exported", b.TYPE_INT_BOOLEAN, False),
            ],
        )
        b.end_element("activity")

    for svc in dex_meta.get("services", []):
        b.start_element(
            "service",
            [
                (_ANDROID_NS, "name", b.TYPE_STRING, svc),
                (_ANDROID_NS, "exported", b.TYPE_INT_BOOLEAN, False),
            ],
        )
        b.end_element("service")

    for rcv in dex_meta.get("receivers", []):
        b.start_element(
            "receiver",
            [
                (_ANDROID_NS, "name", b.TYPE_STRING, rcv),
                (_ANDROID_NS, "exported", b.TYPE_INT_BOOLEAN, False),
            ],
        )
        b.end_element("receiver")

    for idx_p, prv in enumerate(dex_meta.get("providers", [])):
        b.start_element(
            "provider",
            [
                (_ANDROID_NS, "name", b.TYPE_STRING, prv),
                (_ANDROID_NS, "authorities", b.TYPE_STRING, f"{pkg}.recovered.provider{idx_p}"),
                (_ANDROID_NS, "exported", b.TYPE_INT_BOOLEAN, False),
            ],
        )
        b.end_element("provider")

    b.end_element("application")
    b.end_element("manifest")
    b.end_namespace("android", _ANDROID_NS)

    axml_bytes = b.build()
    ver = verify_binary_axml(axml_bytes)
    return axml_bytes, {
        **ver,
        "launcher": launcher,
        "application": dex_meta.get("application_class", ""),
        "activities_cnt": len(dex_meta.get("activities", [])),
        "services_cnt": len(dex_meta.get("services", [])),
        "permissions_cnt": len(dex_meta.get("permissions", [])),
    }
