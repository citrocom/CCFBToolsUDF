# Changelog

## 1.2.0 – 2026-12-11

### New
- Folder `examples/` with eleven ready-to-use scripts: guest WLAN timer, caller popup with call log, new device alert, internet block for device groups, find a lost DECT handset, config/phonebook backup for several boxes, HTML status report, voice message archive, Morse code lamp, "Kein Bier vor 4" (tribute to the `#96*6*` easter egg) and "coming home / leaving" scenes (see `examples/README.md`).
- FRITZ!Box simulator (`tests/mockfritz.py`) extended: host filter, host lookup by MAC, firmware info, voice message list/download, phonebook, click-to-dial configuration, time information, further AHA commands, `/mock/state` and `/mock/boxtime` for checking the results.

### Changed
- Demo: removed `Res_Comments` from the version directives (Windows Explorer does not show comments of .exe files).

## 1.1.1 – 2026-12-04

### Fixed
- `_CCFB_GetPhonePorts` and `_CCFB_HomeAuto_GetDevices` passed on no error if the box could not be queried (e.g. wrong password, box not reachable) and silently returned an empty list. Real errors now set `@error`/`@extended`; only the end of the list (TR-064 713/714) is not an error.
- The expected end of these index enumerations is no longer written to the log as "Error" (only at debug level).

## 1.1.0 – 2026-12-03

### New
- Session cache for values that do not change at runtime: type of internet connection (DSL or cable/fiber), number of the guest WLAN, click-to-dial phones, TR-064 action lists. Example: from the second call on, `_CCFB_GetExternalIP` needs only one instead of two SOAP requests, `_CCFB_GuestWLAN_SetEnable` up to three requests less.
- `_CCFB_ClearCache()` to discard the cache manually. It is cleared automatically on `_CCFB_Reboot`, `_CCFB_WaitForBox`, `_CCFB_TR064_GetServices(True)` and when host, user or password are changed.
- Values are only cached if the box has answered (so a login error is not stored permanently).

### Changed
- Complete project (code comments, messages, demo GUI, documentation, tests) translated to English.

## 1.0.0 – 2026-12-03

First version of CCFBToolsUDF as successor of _FB_Tools 1.650.

### New
- Login according to the current Technical Note: PBKDF2-HMAC-SHA256 (FRITZ!OS ≥ 7.24) via `bcrypt.dll`, automatic MD5 fallback, handling of the login lock (BlockTime), automatic detection of the user name, evaluation of the rights
- Several boxes at the same time (session handles, `_CCFB_Select`)
- Complete TR-064: services from `tr64desc.xml`, any action via `_CCFB_TR064_Call`, actions/arguments via SCPD, content level authentication (own digest calculation, nonce chaining) or HTTP digest, optionally TLS
- TR-064 convenience functions for system, internet/WAN, port forwardings, static routes, home network/hosts, Wake on LAN, parental control, WLAN/guest access, click to dial, phone numbers, call list, phonebooks, call barrings, call deflections, alarm clocks, DECT, answering machines incl. messages, smart home
- Complete AHA HTTP interface (as of 2025-08-05): plugs, radiator controllers incl. boost/window open, lamps (level/color/color temperature), blinds, templates, routines, device table
- Smart Home REST API (FRITZ!OS 8.20/8.50): general access plus convenience functions
- REST API `/api/v0` (e.g. VPN), `data.lua`, `query.lua` as raw access
- `firmwarecfg`: back up settings, restore phonebook, upload answering machine announcements
- Call monitor (TCP 1012)
- Automatic relogin on expired SID
- No external UDF required anymore (`WinHttp.WinHttpRequest.5.1` is used instead of WinHttp.au3)

### Compatibility
- `_FB_Tools.au3`, `_FB_Tools_api.au3`, `_FB_Tools_log.au3` provide all previous functions; where possible they now run via TR-064
