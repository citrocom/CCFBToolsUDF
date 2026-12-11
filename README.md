# CCFBToolsUDF

AutoIt UDF for controlling a **FRITZ!Box** from scripts – successor of my earlier UDF *_FB_Tools* (2012–2015).
It automates tasks that otherwise can only be done by hand in the web interface: switching WLAN/guest access, answering machines, call barrings, call list, phonebooks, home network devices, Wake on LAN, parental control, routes, port forwardings, smart home devices, backing up the settings and much more.

- **New login method**: PBKDF2-HMAC-SHA256 according to the *Technical Note Session ID* (FRITZ!OS 7.24 or newer), automatic MD5 fallback for older firmware
- **TR-064** – the official, version-stable interface – fully usable, plus about 85 convenience functions
- **Smart home** via the AHA HTTP interface (complete) and the new Smart Home REST API (FRITZ!OS 8.20/8.50)
- **Several boxes** at the same time (e.g. for customer environments)
- **No further UDFs required** (the old WinHttp.au3 is no longer needed)
- **Compatibility layer**: existing scripts with `#include "_FB_Tools.au3"` keep running without changes

Requirements: AutoIt 3.3.16.1 or newer, Windows 7 or newer (PBKDF2 via `bcrypt.dll`).

## Files

| File | Content |
|---|---|
| `CCFBToolsUDF.au3` | the UDF (a single file) |
| `CCFBToolsUDF_Demo.au3` | test and demo GUI with function list, **TR-064 explorer** and raw requests to the web interface |
| `_FB_Tools.au3`, `_FB_Tools_api.au3`, `_FB_Tools_log.au3` | compatibility layer for old scripts |
| `CCFBTools.ini.example` | sample configuration |
| `examples/` | eleven ready-to-use example scripts, from guest WLAN timer to "Kein Bier vor 4" (see `examples/README.md`) |
| `tests/` | simulator and test scripts (see `tests/README.md`) |
| `LICENSE`, `NOTICE` | GPL-3.0-or-later with attribution according to §7(b) |

## Preparing the FRITZ!Box

1. Create a **dedicated user for scripts** (*System > FRITZ!Box Users*) with only the rights needed (e.g. "FRITZ!Box settings", "Voice messages, fax messages, FRITZ!App Fon and call list", "Smart Home").
2. **Allow TR-064**: *Home Network > Network > Network Settings > Home network sharing > "Allow access for applications"*.
3. For `_CCFB_Dial`: enable *Telephony > Calls > Dialing aid*.
4. With **two-factor confirmation** enabled, some changes require a confirmation at the box (TR-064 error 866).

The menu names above are those of the English web interface; they may differ slightly depending on the FRITZ!OS version.

## Quick start

```autoit
#include "CCFBToolsUDF.au3"

_CCFB_Open("fritz.box", "script", "secret")   ; empty user = most recently logged-in user
If @error Then Exit

; TR-064 (authenticates itself)
ConsoleWrite("Model: " & _CCFB_GetValue(_CCFB_GetDeviceInfo(), "NewModelName") & @CRLF)
ConsoleWrite("External IP: " & _CCFB_GetExternalIP() & @CRLF)
_CCFB_GuestWLAN_SetEnable(True)
_CCFB_TAM_SetState(0, False)                    ; answering machine 0 off
_CCFB_WakeOnLAN("00:11:22:33:44:55")

; Web interface / smart home (needs a SID; logs in automatically when required)
_CCFB_Login()
If @error Then Exit MsgBox(16, "Login", _CCFB_GetLastError())
_CCFB_AHA_SetSwitch("11657 0240192", True)      ; switch on a FRITZ!DECT 200
ConsoleWrite(_CCFB_ArrayToString(_CCFB_AHA_GetDeviceList()))

_CCFB_Close()                                   ; logs out and releases the session
```

Any TR-064 action (names according to the AVM docs or the TR-064 explorer of the demo):

```autoit
Local $aRes = _CCFB_TR064_Call("WLANConfiguration3", "X_AVM-DE_GetWLANExtInfo")
ConsoleWrite(_CCFB_GetValue($aRes, "NewX_AVM-DE_TimeRemain") & @CRLF)
_CCFB_TR064_Call("X_AVM-DE_OnTel1", "SetDeflectionEnable", _CCFB_Args("NewDeflectionId", 0, "NewEnable", 1))
```

Several boxes:

```autoit
Local $hA = _CCFB_OpenFromIni(@ScriptDir & "\CCFBTools.ini", "Box")
Local $hB = _CCFB_OpenFromIni(@ScriptDir & "\CCFBTools.ini", "Box2")
_CCFB_Select($hA)
ConsoleWrite(_CCFB_GetExternalIP() & @CRLF)
_CCFB_Select($hB)
ConsoleWrite(_CCFB_GetExternalIP() & @CRLF)
```

## Error handling

On failure every function sets `@error` (constants `$CCFB_ERR_*`) and `@extended`; `_CCFB_GetLastError()` returns the error as plain text, `_CCFB_GetLastResponse()` the last raw response.

| @error | Meaning | @extended |
|---|---|---|
| `$CCFB_ERR_HTTP` | no connection / HTTP error | HTTP status (0 = no connection) |
| `$CCFB_ERR_LOGIN` | login failed | lock time in seconds, if any |
| `$CCFB_ERR_TR064` | TR-064 error of the box | UPnP code: 401 unknown action, 402 invalid arguments, 606 not authorized, 713/714 invalid index/entry, 820 internal error, 866–868 two-factor |
| `$CCFB_ERR_NOSERVICE` | service does not exist on this box | |
| `$CCFB_ERR_FAILED` | rejected by the box / value unknown (e.g. AHA "inval") | |

Logging: `_CCFB_SetLog($CCFB_LOG_VERBOSE, True, "C:\Logs\fb.log")` – or pass your own function (`_CCFB_SetLog(Default, Default, Default, "MyLog")`, signature `MyLog($sText, $iLevel)`), e.g. as a bridge to LogFile.au3. Passwords are never logged; at debug level SIDs and responses are logged.

## Interfaces and stability

| Interface | Functions | Stability |
|---|---|---|
| TR-064 (SOAP, port 49000/49443) | `_CCFB_TR064_*` and most convenience functions | **officially documented**, version-stable – preferred |
| AHA HTTP interface | `_CCFB_AHA_*` | official, frozen according to FRITZ!, remains available |
| Smart Home REST API | `_CCFB_SHRest_*` | official from FRITZ!OS 8.20, successor of AHA |
| Web interface `data.lua`, `query.lua`, `/api/v0/generic`, `firmwarecfg` | `_CCFB_Web_*`, `_CCFB_VPN_*`, `_CCFB_DataLua`, `_CCFB_QueryLua`, `_CCFB_ApiRequest` | **unofficial**, may change with every FRITZ!OS version |

Functions without an official counterpart (box name, parental control lists, network list cleanup, LED, CPU temperature, VPN, backup) use the web interface. What exactly the web interface sends is shown by the browser's developer tools (F12 > Network); with `_CCFB_DataLua()` or the "Web interface (raw)" tab of the demo this can be reproduced directly.

## Function overview

- **Sessions**: `_CCFB_Open`, `_CCFB_OpenFromIni`, `_CCFB_Close`, `_CCFB_Select`, `_CCFB_GetCurrent`, `_CCFB_SetOption`, `_CCFB_GetOption`, `_CCFB_ClearCache`
- **Login**: `_CCFB_Login`, `_CCFB_LoginViaTR064`, `_CCFB_Logout`, `_CCFB_IsLoggedIn`, `_CCFB_GetSID`, `_CCFB_SetSID`, `_CCFB_GetRights`, `_CCFB_HasRight`, `_CCFB_GetUserList`, `_CCFB_CalcResponsePBKDF2`, `_CCFB_CalcResponseMD5`
- **General**: `_CCFB_Version`, `_CCFB_GetLastError`, `_CCFB_GetLastResponse`, `_CCFB_GetLastHeaders`, `_CCFB_SetLog`, `_CCFB_Log`, `_CCFB_GetValue`, `_CCFB_ArrayToString`, `_CCFB_Args`, `_CCFB_UrlEncode`, `_CCFB_UrlDecode`, `_CCFB_BoxReady`, `_CCFB_GetBoxInfoXML`, `_CCFB_GetSystemStatus`
- **TR-064 core**: `_CCFB_TR064_GetServices`, `_CCFB_TR064_HasService`, `_CCFB_TR064_Call`, `_CCFB_TR064_GetActions`, `_CCFB_TR064_GetUrl`, `_CCFB_TR064_DownloadPath`, `_CCFB_TR064_UseTLS`
- **System**: `_CCFB_GetDeviceInfo`, `_CCFB_GetFirmwareVersion`, `_CCFB_GetDeviceLog`, `_CCFB_Reboot`, `_CCFB_WaitForBox`, `_CCFB_GetTimeInfo`, `_CCFB_SetNTPServers`, `_CCFB_FirmwareGetInfo`, `_CCFB_FirmwareUpdate`, `_CCFB_GetCurrentUser`
- **Internet/WAN**: `_CCFB_GetExternalIP`, `_CCFB_GetWANStatus`, `_CCFB_IsInternetConnected`, `_CCFB_Reconnect`, `_CCFB_GetLinkProperties`, `_CCFB_GetTrafficInfo`, `_CCFB_GetOnlineMonitor`, `_CCFB_GetDSLInfo`, `_CCFB_PortMapping_List/_Add/_Delete`, `_CCFB_GetMyFritzInfo`, `_CCFB_GetRemoteAccessInfo`, `_CCFB_GetDDNSInfo`
- **Static routes**: `_CCFB_Route_List`, `_CCFB_Route_Add`, `_CCFB_Route_Delete`, `_CCFB_Route_SetEnable`
- **Home network**: `_CCFB_Hosts_GetList`, `_CCFB_Hosts_GetByMAC`, `_CCFB_Hosts_GetByIP`, `_CCFB_WakeOnLAN`, `_CCFB_Hosts_SetName`, `_CCFB_Hosts_GetMeshTopology`, `_CCFB_Hosts_SetInternetAccess`, `_CCFB_Hosts_GetInternetAccess`, `_CCFB_GetLANInfo`
- **WLAN**: `_CCFB_WLAN_GetCount`, `_CCFB_WLAN_GetGuestIndex`, `_CCFB_WLAN_GetInfo`, `_CCFB_WLAN_GetEnable`, `_CCFB_WLAN_SetEnable`, `_CCFB_WLAN_SetAll`, `_CCFB_WLAN_SetSSID`, `_CCFB_WLAN_GetPassword`, `_CCFB_WLAN_SetPassword`, `_CCFB_WLAN_GetClients`, `_CCFB_GuestWLAN_GetInfo`, `_CCFB_GuestWLAN_SetEnable`, `_CCFB_GuestWLAN_SetPassword`
- **Telephony**: `_CCFB_Dial`, `_CCFB_DialHangup`, `_CCFB_DialGetPhone`, `_CCFB_DialSetPhone`, `_CCFB_GetPhonePorts`, `_CCFB_GetNumbers`, `_CCFB_GetVoIPAccounts`, `_CCFB_CallList_Get`, `_CCFB_CallList_GetArray`, `_CCFB_Phonebook_List`, `_CCFB_Phonebook_Download`, `_CCFB_Phonebook_GetEntries`, `_CCFB_Phonebook_AddEntry`, `_CCFB_Phonebook_DeleteEntry`, `_CCFB_CallBarring_GetList`, `_CCFB_CallBarring_Add`, `_CCFB_CallBarring_Delete`, `_CCFB_CallBarring_DeleteNumber`, `_CCFB_Deflection_List`, `_CCFB_Deflection_SetEnable`, `_CCFB_AlarmClock_List`, `_CCFB_AlarmClock_SetEnable`, `_CCFB_DECT_GetHandsets`
- **Answering machine**: `_CCFB_TAM_GetList`, `_CCFB_TAM_GetInfo`, `_CCFB_TAM_GetState`, `_CCFB_TAM_SetState`, `_CCFB_TAM_GetMessages`, `_CCFB_TAM_DownloadMessage`, `_CCFB_TAM_MarkMessage`, `_CCFB_TAM_DeleteMessage`
- **Smart home (TR-064)**: `_CCFB_HomeAuto_GetDevices`, `_CCFB_HomeAuto_GetDevice`, `_CCFB_HomeAuto_SetSwitch`
- **Smart home (AHA)**: `_CCFB_AHA_Command`, `_CCFB_AHA_GetSwitchList`, `_CCFB_AHA_SetSwitch`, `_CCFB_AHA_ToggleSwitch`, `_CCFB_AHA_GetSwitchState/Present/Power/Energy`, `_CCFB_AHA_GetName`, `_CCFB_AHA_SetName`, `_CCFB_AHA_GetTemperature`, `_CCFB_AHA_GetHkrSetTemperature/Comfort/Eco`, `_CCFB_AHA_SetHkrTemperature`, `_CCFB_AHA_SetHkrBoost`, `_CCFB_AHA_SetHkrWindowOpen`, `_CCFB_AHA_HkrToCelsius`, `_CCFB_AHA_CelsiusToHkr`, `_CCFB_AHA_SetSimpleOnOff`, `_CCFB_AHA_SetLevel`, `_CCFB_AHA_SetLevelPercentage`, `_CCFB_AHA_SetColor`, `_CCFB_AHA_SetUnmappedColor`, `_CCFB_AHA_SetColorTemperature`, `_CCFB_AHA_GetColorDefaults`, `_CCFB_AHA_SetBlind`, `_CCFB_AHA_GetDeviceListInfos`, `_CCFB_AHA_GetDeviceInfos`, `_CCFB_AHA_GetBasicDeviceStats`, `_CCFB_AHA_GetDeviceList`, `_CCFB_AHA_GetTemplateList`, `_CCFB_AHA_ApplyTemplate`, `_CCFB_AHA_GetTriggerList`, `_CCFB_AHA_SetTriggerActive`
- **Smart home (REST)**: `_CCFB_SHRest_Get/_Put/_Post`, `_CCFB_SHRest_GetOverview/Devices/Units/Groups/Templates/Triggers/Unit`, `_CCFB_SHRest_SetOnOff`, `_CCFB_SHRest_SetLevel`, `_CCFB_SHRest_SetTemperature`, `_CCFB_SHRest_SetBlind`, `_CCFB_SHRest_ApplyTemplate`
- **Web interface (unofficial)**: `_CCFB_WebRequest`, `_CCFB_DataLua`, `_CCFB_QueryLua`, `_CCFB_ApiRequest`, `_CCFB_Web_GetBoxName`, `_CCFB_Web_SetBoxName`, `_CCFB_Web_FilterList_Get/_Set` (black-/whitelist), `_CCFB_Web_SetDeviceInternetBlock`, `_CCFB_Web_SetDeviceProfile`, `_CCFB_Web_GetNetworkDevices`, `_CCFB_Web_CleanupNetworkDevices`, `_CCFB_Web_GetOverview`, `_CCFB_Web_SetLED`, `_CCFB_Web_GetCPUTemperature`, `_CCFB_Web_ClearEventLog`, `_CCFB_VPN_GetList`, `_CCFB_VPN_SetActive`
- **firmwarecfg**: `_CCFB_Web_ExportConfig`, `_CCFB_Web_PhonebookUpload`, `_CCFB_Web_TAMUploadAnnouncement`, `_CCFB_Web_TAMSetDefaultAnnouncement`
- **Call monitor**: `_CCFB_CallMonitor_Enable`, `_CCFB_CallMonitor_Open`, `_CCFB_CallMonitor_Read`, `_CCFB_CallMonitor_Close`, `_CCFB_SetDateTimeByDial`

Values that do not change at runtime (type of internet connection, guest WLAN number, click-to-dial phones, TR-064 action lists) are cached per session; `_CCFB_ClearCache()` discards them if the box is reconfigured while the script is running.

Table results (lists) contain the column names in row 0; single queries return 2D arrays `[Name][Value]`, to be read with `_CCFB_GetValue()`.

## Migrating from _FB_Tools

Old scripts: put the three `_FB_Tools*.au3` of this project together with `CCFBToolsUDF.au3` into the existing include folder (replacing the old files). The old `_FB_Tools.ini` is still read. `WinHttp.au3` is no longer needed.

| old | new | Note |
|---|---|---|
| `_FB_Init`, `_FB_LogIn`, `_FB_logout` | `_CCFB_Open`/`_CCFB_OpenFromIni`, `_CCFB_Login`, `_CCFB_Logout` | login now PBKDF2, user is determined automatically |
| `_FB_PostForm`, `_FB_GetRequest`, `_FB_Request` | `_CCFB_WebRequest`, `_CCFB_DataLua` | new: SID added automatically, values URL-encoded, auto relogin |
| `_FB_SetWLANbyDial` | `_CCFB_WLAN_SetAll` | TR-064 instead of dial code |
| `_FB_Get/SetWLANsettings`, `_FB_Get/SetGuestWLANsettings` | `_CCFB_WLAN_*`, `_CCFB_GuestWLAN_*` | guest: active, SSID and key are taken over |
| `_FB_Reboot`, `_FB_ReconnectInternet` | `_CCFB_Reboot`, `_CCFB_Reconnect` | TR-064 |
| `_FB_Dial`, `_FB_SetDialPort`, `_FB_Dial_Hangup` | `_CCFB_Dial`, `_CCFB_DialSetPhone`, `_CCFB_DialHangup` | phone now by name; old port numbers 1–3, 50, 60–65 are mapped |
| `_FB_GetFonecallslist` | `_CCFB_CallList_Get` / `_CCFB_CallList_GetArray` | |
| `_FB_GetMSNs` | `_CCFB_GetNumbers` | column "active" is not available via TR-064 ("unknown") |
| `_FB_Get/Set/ToggleTAMState` | `_CCFB_TAM_GetState`/`_SetState` | |
| `_FB_GetBlacklist`, `_FB_Blacklist`, `_FB_UnBlacklist` | `_CCFB_CallBarring_*` | incoming via TR-064; outgoing barrings still via the old web interface procedure |
| `GetAllStaticRoutesIPV4` & co. | `_CCFB_Route_*` | TR-064 Layer3Forwarding instead of HTML parsing |
| `_FB_GetVPNs`, `_FB_SwitchVPN` | `_CCFB_VPN_GetList`, `_CCFB_VPN_SetActive` | via `/api/v0/generic/vpn` (FRITZ!OS ≥ 7.5x) |
| `_FB_PhoneBookDownload`/`Upload` | `_CCFB_Phonebook_Download`, `_CCFB_Web_PhonebookUpload` | |
| `_FB_UploadTAMVoice`, `_FB_SetDefaultTAMVoice` | `_CCFB_Web_TAMUploadAnnouncement`, `_CCFB_Web_TAMSetDefaultAnnouncement` | |
| `_FB_Get/SetBoxname`, `_FB_*KidsBlacklist`, `_FB_CleanupNetworkDevices` | `_CCFB_Web_*` | web interface (unofficial) |
| `_FB_GetDECTsettings`, `_FB_GetLANsettings`, `_FB_GetTAM`, `_FB_SetTAM` etc. | – | taken over unchanged ("Legacy"), only work as long as the old web interface pages exist |

`_FB_Logfile()` is provided by `_FB_Tools_log.au3`. If you additionally include a file of your own that already defines `_FB_Logfile()`, remove the `#include "_FB_Tools_log.au3"` from `_FB_Tools_api.au3`.

Note: values returned by the old functions keep their previous (partly German) format, e.g. the number types "Festnetz"/"Mobilfunk" of `_FB_GetMSNs`, so existing scripts do not need to be changed.

## Test and development status

Tested under Wine against a FRITZ!Box simulator that emulates login (PBKDF2/MD5), TR-064 with content level authentication, AHA, `data.lua`, REST API, `firmwarecfg` and call monitor (90 UDF tests, 38 compatibility tests), plus the calculation examples from the AVM documents (PBKDF2, MD5 with umlaut, TR-064 digest). **Not yet tested against a real box** are in particular: HTTP digest mode (`TR064Auth = 1`), HTTPS/TLS, the unofficial web interface functions and the legacy functions of the compatibility layer.

Note on the AVM documentation: the PBKDF2 response example in the *Dec 2020* edition of the Technical Note is wrong; the one in the 2021 edition (`5A1722$1798a167…`) is correct and is what the UDF is tested against.

## Sources

- FRITZ! interface documentation: https://fritz.com/schnittstellen (TR-064 services, AHA HTTP interface, Smart Home REST API, Technical Note Session ID)
- fritzconnection (Python): https://github.com/kbr/fritzconnection
- FritzBoxShell: https://github.com/jhubig/FritzBoxShell
- _FB_Tools (predecessor, AutoIt forum): https://www.autoitscript.com/forum/topic/138989-fb-tools-manage-your-fritzbox-from-autoit/

## License

GPL-3.0-or-later with an additional term according to §7(b) GPLv3 (attribution) – see `LICENSE` and `NOTICE`.
© 2026 Markus Debus, CITRO Computer. FRITZ!, FRITZ!Box and FRITZ!OS are trademarks of FRITZ! GmbH; this project is not affiliated with it.
