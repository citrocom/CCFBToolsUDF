#include-once
; SPDX-License-Identifier: GPL-3.0-or-later
; ===============================================================================================================================
; Title .........: CCFBToolsUDF
; Version .......: 1.1.1
; AutoIt Version : 3.3.16.1 (or newer)
; Language ......: English
; Description ...: Control a FRITZ!Box from AutoIt scripts.
;                  Supported interfaces:
;                  - Web interface login via login_sid.lua?version=2 (PBKDF2 from FRITZ!OS 7.24, MD5 fallback)
;                  - TR-064 (SOAP, official AVM/FRITZ! interface) incl. content level and HTTP digest authentication
;                  - AHA HTTP interface (smart home, homeautoswitch.lua)
;                  - Smart Home REST API (/api/v0/smarthome, FRITZ!OS 8.20 or newer)
;                  - Web interface pages data.lua / query.lua / firmwarecfg (unofficial, subject to change)
;                  - Call monitor (TCP port 1012)
; Author(s) .....: Markus Debus, CITRO Computer
; Remarks .......: Successor of my earlier UDF _FB_Tools (2012-2015)
; Copyright .....: (c) 2026 Markus Debus, CITRO Computer
; License .......: GPL-3.0-or-later with an additional term according to section 7(b) GPLv3 (attribution), see LICENSE and NOTICE
; Documentation : README.md
; ===============================================================================================================================

#include <Crypt.au3>
#include <StringConstants.au3>
#include <FileConstants.au3>

; #CONSTANTS# ===================================================================================================================
Global Const $CCFB_VERSION = "1.1.1"

; Error codes (@error) of the UDF
Global Const $CCFB_ERR_OK = 0
Global Const $CCFB_ERR_PARAM = 1            ; invalid parameter
Global Const $CCFB_ERR_NOSESSION = 2        ; no (valid) session open
Global Const $CCFB_ERR_HTTP = 3             ; HTTP/connection error (@extended = HTTP status, 0 = no connection)
Global Const $CCFB_ERR_LOGIN = 4            ; login failed
Global Const $CCFB_ERR_NOTLOGGEDIN = 5      ; not logged in / SID invalid
Global Const $CCFB_ERR_TR064 = 6            ; TR-064 error (@extended = UPnP error code, e.g. 401, 402, 606, 714, 820, 866)
Global Const $CCFB_ERR_NOSERVICE = 7        ; TR-064 service/action not available
Global Const $CCFB_ERR_PARSE = 8            ; response could not be parsed
Global Const $CCFB_ERR_NOTFOUND = 9         ; requested element not found
Global Const $CCFB_ERR_CRYPTO = 10          ; hash/PBKDF2 error
Global Const $CCFB_ERR_FILE = 11            ; file error
Global Const $CCFB_ERR_FAILED = 12          ; action rejected by the box / result not as expected

; TR-064 authentication modes
Global Const $CCFB_TR064AUTH_CONTENT = 0     ; SOAP content level authentication (default, own digest calculation)
Global Const $CCFB_TR064AUTH_HTTPDIGEST = 1  ; HTTP digest by WinHTTP

; Log levels
Global Const $CCFB_LOG_ERROR = 0
Global Const $CCFB_LOG_INFO = 1
Global Const $CCFB_LOG_VERBOSE = 2
Global Const $CCFB_LOG_DEBUG = 3

; Columns of the session table (internal)
Global Const $__CCFB_S_INUSE = 0
Global Const $__CCFB_S_HOST = 1
Global Const $__CCFB_S_USER = 2
Global Const $__CCFB_S_PASS = 3
Global Const $__CCFB_S_WEBHTTPS = 4
Global Const $__CCFB_S_WEBPORT = 5
Global Const $__CCFB_S_TR64PORT = 6
Global Const $__CCFB_S_TR64SSLPORT = 7
Global Const $__CCFB_S_TR64TLS = 8
Global Const $__CCFB_S_IGNORECERT = 9
Global Const $__CCFB_S_TIMEOUT = 10
Global Const $__CCFB_S_SID = 11
Global Const $__CCFB_S_RIGHTS = 12
Global Const $__CCFB_S_NONCE = 13
Global Const $__CCFB_S_REALM = 14
Global Const $__CCFB_S_SERVICES = 15
Global Const $__CCFB_S_TR64AUTH = 16
Global Const $__CCFB_S_AUTORELOGIN = 17
Global Const $__CCFB_S_LOGINUSER = 18
Global Const $__CCFB_S_MAXBLOCKWAIT = 19
Global Const $__CCFB_S_CACHE = 20
Global Const $__CCFB_S_COLS = 21
; ===============================================================================================================================

; #VARIABLES# ===================================================================================================================
Global $__g_aCCFB_Sess[1][$__CCFB_S_COLS]   ; index 0 stays unused, handles start at 1
Global $__g_iCCFB_Cur = 0                    ; currently selected session
Global $__g_iCCFB_LogLevel = $CCFB_LOG_INFO
Global $__g_bCCFB_LogConsole = True
Global $__g_sCCFB_LogFile = ""
Global $__g_sCCFB_LogFunc = ""               ; own log function: Func MyLog($sText, $iLevel)
Global $__g_bCCFB_ListScan = False          ; True while an index enumeration runs (see __CCFB_Err)
Global $__g_sCCFB_LastError = ""
Global $__g_sCCFB_LastResponse = ""          ; last raw response (text)
Global $__g_sCCFB_LastHeaders = ""           ; last response headers
Global $__g_iCCFB_LastStatus = 0             ; last HTTP status
Global $__g_sCCFB_UserAgent = "CCFBToolsUDF/" & $CCFB_VERSION & " (AutoIt)"
Global $__g_iCCFB_ComErr = 0
Global $__g_sCCFB_ComErrText = ""
; ===============================================================================================================================

; #CURRENT# =====================================================================================================================
; Sessions:    _CCFB_Open, _CCFB_OpenFromIni, _CCFB_Close, _CCFB_Select, _CCFB_GetCurrent, _CCFB_SetOption, _CCFB_GetOption,
;              _CCFB_ClearCache
; Login:       _CCFB_Login, _CCFB_LoginViaTR064, _CCFB_Logout, _CCFB_IsLoggedIn, _CCFB_GetSID, _CCFB_SetSID, _CCFB_GetRights,
;              _CCFB_HasRight, _CCFB_GetUserList, _CCFB_CalcResponsePBKDF2, _CCFB_CalcResponseMD5
; General:     _CCFB_Version, _CCFB_GetLastError, _CCFB_GetLastResponse, _CCFB_GetLastHeaders, _CCFB_SetLog, _CCFB_Log,
;              _CCFB_BoxReady, _CCFB_GetBoxInfoXML, _CCFB_GetSystemStatus, _CCFB_GetValue, _CCFB_ArrayToString
; Web/raw:     _CCFB_WebRequest, _CCFB_DataLua, _CCFB_QueryLua, _CCFB_ApiRequest, _CCFB_UrlEncode, _CCFB_UrlDecode
; TR-064:      see section TR-064, Smart Home: see sections AHA and REST, WebIF: section web interface
; ===============================================================================================================================

#Region General / logging / errors

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Version
; Description ...: Returns the version of the UDF.
; ===============================================================================================================================
Func _CCFB_Version()
	Return $CCFB_VERSION
EndFunc   ;==>_CCFB_Version

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetLastError
; Description ...: Returns the text of the last error.
; ===============================================================================================================================
Func _CCFB_GetLastError()
	Return $__g_sCCFB_LastError
EndFunc   ;==>_CCFB_GetLastError

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetLastResponse
; Description ...: Returns the last raw response of the box (text), e.g. for troubleshooting.
; ===============================================================================================================================
Func _CCFB_GetLastResponse()
	Return $__g_sCCFB_LastResponse
EndFunc   ;==>_CCFB_GetLastResponse

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetLastHeaders
; Description ...: Returns the HTTP headers of the last response (e.g. for Content-Disposition/file names).
; ===============================================================================================================================
Func _CCFB_GetLastHeaders()
	Return $__g_sCCFB_LastHeaders
EndFunc   ;==>_CCFB_GetLastHeaders

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SetLog
; Description ...: Configures logging.
; Parameters ....: $iLevel    - $CCFB_LOG_ERROR (0) ... $CCFB_LOG_DEBUG (3). Default = unchanged
;                  $bConsole  - True: output via ConsoleWrite. Default = unchanged
;                  $sLogFile  - path of a log file ("" = no file). Default = unchanged
;                  $sLogFunc  - name of your own function Func X($sText, $iLevel) (e.g. bridge to LogFile.au3), "" = none
; Remarks .......: Passwords are never logged. At DEBUG level, however, SIDs and responses of the box are logged.
; ===============================================================================================================================
Func _CCFB_SetLog($iLevel = Default, $bConsole = Default, $sLogFile = Default, $sLogFunc = Default)
	If $iLevel <> Default Then $__g_iCCFB_LogLevel = Int($iLevel)
	If $bConsole <> Default Then $__g_bCCFB_LogConsole = (__CCFB_Bool($bConsole) = 1)
	If $sLogFile <> Default Then $__g_sCCFB_LogFile = $sLogFile
	If $sLogFunc <> Default Then $__g_sCCFB_LogFunc = $sLogFunc
	Return 1
EndFunc   ;==>_CCFB_SetLog

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Log
; Description ...: Writes a message to the log (also used internally).
; ===============================================================================================================================
Func _CCFB_Log($sText, $iLevel = $CCFB_LOG_INFO)
	If $iLevel > $__g_iCCFB_LogLevel Then Return
	Local $sLine = @YEAR & "-" & @MON & "-" & @MDAY & " " & @HOUR & ":" & @MIN & ":" & @SEC & " [CCFB] " & $sText
	If $__g_bCCFB_LogConsole Then ConsoleWrite($sLine & @CRLF)
	If $__g_sCCFB_LogFile <> "" Then
		Local $hFile = FileOpen($__g_sCCFB_LogFile, $FO_APPEND + $FO_UTF8_NOBOM + $FO_CREATEPATH)
		If $hFile <> -1 Then
			FileWriteLine($hFile, $sLine)
			FileClose($hFile)
		EndIf
	EndIf
	If $__g_sCCFB_LogFunc <> "" Then Call($__g_sCCFB_LogFunc, $sText, $iLevel)
EndFunc   ;==>_CCFB_Log

; Sets the error text and returns the return value with @error/@extended
Func __CCFB_Err($iError, $iExtended, $sText, $vReturn = 0)
	$__g_sCCFB_LastError = $sText
	; the expected end of an index enumeration (TR-064 713/714) is not an error -> only log at debug level
	If $__g_bCCFB_ListScan And __CCFB_IsListEnd($iError, $iExtended) Then
		_CCFB_Log("End of list: " & $sText, $CCFB_LOG_DEBUG)
	Else
		_CCFB_Log("Error: " & $sText, $CCFB_LOG_ERROR)
	EndIf
	Return SetError($iError, $iExtended, $vReturn)
EndFunc   ;==>__CCFB_Err

; True if @error/@extended mark the end of a TR-064 index enumeration (713 invalid array index, 714 no such entry)
Func __CCFB_IsListEnd($iError, $iExtended)
	Return $iError = $CCFB_ERR_TR064 And ($iExtended = 713 Or $iExtended = 714)
EndFunc   ;==>__CCFB_IsListEnd

; COM error handling (registered locally per call, does not permanently replace a global handler of the main script)
Func __CCFB_ComErrFunc($oError)
	$__g_iCCFB_ComErr = $oError.number
	$__g_sCCFB_ComErrText = "COM error 0x" & Hex($oError.number, 8) & ": " & StringStripWS($oError.description & " " & $oError.windescription, 3)
EndFunc   ;==>__CCFB_ComErrFunc

#EndRegion General / logging / errors

#Region Sessions

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Open
; Description ...: Creates a new connection (session) to a FRITZ!Box and selects it as the current session.
;                  Does NOT log in yet - use _CCFB_Login() for that (web interface/AHA). TR-064 calls
;                  authenticate themselves with user/password.
; Syntax ........: _CCFB_Open([$sHost = "fritz.box" [, $sUser = "" [, $sPassword = "" [, $bHTTPS = False [, $iWebPort = Default]]]]])
; Parameters ....: $sHost     - host name or IP of the box (without http://)
;                  $sUser     - user name. Empty = the most recently logged-in user is determined automatically
;                               (from FRITZ!OS 7.24 there is technically always a user name)
;                  $sPassword - password
;                  $bHTTPS    - True = access the web interface via HTTPS (certificate errors are ignored by default,
;                               see option "IgnoreCertErrors")
;                  $iWebPort  - port of the web interface (default: 80 or 443, for remote access e.g. the MyFRITZ! port)
; Return values .: Success - session handle (number >= 1)
;                  Failure - 0, @error = $CCFB_ERR_PARAM
; ===============================================================================================================================
Func _CCFB_Open($sHost = "fritz.box", $sUser = "", $sPassword = "", $bHTTPS = False, $iWebPort = Default)
	$sHost = StringStripWS($sHost, 3)
	$sHost = StringRegExpReplace($sHost, "(?i)^https?://", "")
	$sHost = StringRegExpReplace($sHost, "/.*$", "")
	If $sHost = "" Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "_CCFB_Open: no host given"))
	If $iWebPort = Default Or $iWebPort = "" Then $iWebPort = ($bHTTPS ? 443 : 80)

	Local $iHandle = 0
	For $i = 1 To UBound($__g_aCCFB_Sess) - 1
		If Not $__g_aCCFB_Sess[$i][$__CCFB_S_INUSE] Then
			$iHandle = $i
			ExitLoop
		EndIf
	Next
	If $iHandle = 0 Then
		ReDim $__g_aCCFB_Sess[UBound($__g_aCCFB_Sess) + 1][$__CCFB_S_COLS]
		$iHandle = UBound($__g_aCCFB_Sess) - 1
	EndIf

	Local $aEmpty[0][4]
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_INUSE] = True
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_HOST] = $sHost
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_USER] = $sUser
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_PASS] = $sPassword
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_WEBHTTPS] = (__CCFB_Bool($bHTTPS) = 1)
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_WEBPORT] = Int($iWebPort)
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_TR64PORT] = 49000
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_TR64SSLPORT] = 49443
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_TR64TLS] = False
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_IGNORECERT] = True
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_TIMEOUT] = 15000
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_SID] = "0000000000000000"
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_RIGHTS] = ""
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_NONCE] = ""
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_REALM] = ""
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_SERVICES] = $aEmpty
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_TR64AUTH] = $CCFB_TR064AUTH_CONTENT
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_AUTORELOGIN] = True
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_LOGINUSER] = ""
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_MAXBLOCKWAIT] = 30
	Local $aNoCache[0][2]
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_CACHE] = $aNoCache
	$__g_iCCFB_Cur = $iHandle
	_CCFB_Log("Session " & $iHandle & " for " & $sHost & " created", $CCFB_LOG_VERBOSE)
	Return $iHandle
EndFunc   ;==>_CCFB_Open

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_OpenFromIni
; Description ...: Like _CCFB_Open, but reads the data from an INI file (section [Box]).
; Parameters ....: $sIniFile - path of the INI (default: @ScriptDir & "\CCFBTools.ini")
;                  $sSection - section name (default "Box"), allows several boxes in one INI
; Remarks .......: Keys: host, username, password, https (0/1), webport, tr064tls (0/1), ignorecert (0/1),
;                  timeout (ms), tr064auth (0=content, 1=httpdigest), loglevel, logfile
;                  For compatibility with the old _FB_Tools.ini, localfritzbox_ip_or_name and local_config_port are read as well.
;                  Caution: passwords in INI files are stored in plain text - protect the file accordingly.
; ===============================================================================================================================
Func _CCFB_OpenFromIni($sIniFile = Default, $sSection = "Box")
	If $sIniFile = Default Or $sIniFile = "" Then $sIniFile = @ScriptDir & "\CCFBTools.ini"
	If Not FileExists($sIniFile) Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "_CCFB_OpenFromIni: INI not found: " & $sIniFile))
	Local $sHost = IniRead($sIniFile, $sSection, "host", "")
	If $sHost = "" Then $sHost = IniRead($sIniFile, $sSection, "localfritzbox_ip_or_name", "fritz.box")
	Local $sUser = IniRead($sIniFile, $sSection, "username", "")
	Local $sPass = IniRead($sIniFile, $sSection, "password", "")
	Local $bHTTPS = (Int(IniRead($sIniFile, $sSection, "https", "0")) = 1)
	Local $iPort = IniRead($sIniFile, $sSection, "webport", "")
	If $iPort = "" Then $iPort = IniRead($sIniFile, $sSection, "local_config_port", "")
	If $iPort = "" Then $iPort = Default
	Local $h = _CCFB_Open($sHost, $sUser, $sPass, $bHTTPS, $iPort)
	If @error Then Return SetError(@error, @extended, 0)
	_CCFB_SetOption("TR064TLS", Int(IniRead($sIniFile, $sSection, "tr064tls", "0")) = 1)
	_CCFB_SetOption("IgnoreCertErrors", Int(IniRead($sIniFile, $sSection, "ignorecert", "1")) = 1)
	_CCFB_SetOption("Timeout", Int(IniRead($sIniFile, $sSection, "timeout", "15000")))
	_CCFB_SetOption("TR064Auth", Int(IniRead($sIniFile, $sSection, "tr064auth", "0")))
	Local $sLL = IniRead($sIniFile, "Log", "loglevel", "")
	If $sLL <> "" Then _CCFB_SetLog(Int($sLL))
	Local $sLF = IniRead($sIniFile, "Log", "logfile", "")
	If $sLF <> "" Then _CCFB_SetLog(Default, Default, $sLF)
	Return $h
EndFunc   ;==>_CCFB_OpenFromIni

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Close
; Description ...: Logs out the session (if logged in) and releases it.
; Parameters ....: $iHandle - session handle (default = current session)
; ===============================================================================================================================
Func _CCFB_Close($iHandle = Default)
	If $iHandle = Default Then $iHandle = $__g_iCCFB_Cur
	If Not __CCFB_ValidHandle($iHandle) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $iOld = $__g_iCCFB_Cur
	$__g_iCCFB_Cur = $iHandle
	If $__g_aCCFB_Sess[$iHandle][$__CCFB_S_SID] <> "0000000000000000" Then _CCFB_Logout()
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_INUSE] = False
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_PASS] = ""
	$__g_iCCFB_Cur = ($iOld = $iHandle) ? 0 : $iOld
	Return 1
EndFunc   ;==>_CCFB_Close

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Select
; Description ...: Selects the session that all further calls refer to (when using several boxes).
; ===============================================================================================================================
Func _CCFB_Select($iHandle)
	If Not __CCFB_ValidHandle($iHandle) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_Select: invalid handle " & $iHandle))
	$__g_iCCFB_Cur = $iHandle
	Return 1
EndFunc   ;==>_CCFB_Select

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetCurrent
; Description ...: Returns the handle of the current session (0 = none).
; ===============================================================================================================================
Func _CCFB_GetCurrent()
	Return $__g_iCCFB_Cur
EndFunc   ;==>_CCFB_GetCurrent

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SetOption
; Description ...: Sets an option of the current session.
; Parameters ....: $sOption - "Host", "User", "Password", "HTTPS" (web interface), "WebPort", "TR064Port" (default 49000),
;                             "TR064SSLPort" (default 49443), "TR064TLS" (True = TR-064 via HTTPS),
;                             "IgnoreCertErrors" (default True, the FRITZ!Box uses self-signed certificates),
;                             "Timeout" (ms, default 15000), "TR064Auth" ($CCFB_TR064AUTH_CONTENT / _HTTPDIGEST),
;                             "AutoRelogin" (default True: log in again automatically when the SID has expired),
;                             "MaxBlockWait" (seconds, default 30: how long a login lock (BlockTime) is waited for)
;                  $vValue  - new value
; ===============================================================================================================================
Func _CCFB_SetOption($sOption, $vValue)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_SetOption: no session"))
	Local $iCol = __CCFB_OptionCol($sOption)
	If $iCol < 0 Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "_CCFB_SetOption: unknown option " & $sOption))
	Switch $iCol
		Case $__CCFB_S_WEBHTTPS, $__CCFB_S_TR64TLS, $__CCFB_S_IGNORECERT, $__CCFB_S_AUTORELOGIN
			$vValue = (__CCFB_Bool($vValue) = 1)
		Case $__CCFB_S_WEBPORT, $__CCFB_S_TR64PORT, $__CCFB_S_TR64SSLPORT, $__CCFB_S_TIMEOUT, $__CCFB_S_TR64AUTH, $__CCFB_S_MAXBLOCKWAIT
			$vValue = Int($vValue)
		Case $__CCFB_S_USER, $__CCFB_S_PASS, $__CCFB_S_HOST
			; credentials changed -> discard TR-064 nonce
			$__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_NONCE] = ""
			$__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_LOGINUSER] = ""
			_CCFB_ClearCache()
			If $iCol = $__CCFB_S_HOST Then
				Local $aNoSvc[0][4]
				$__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_SERVICES] = $aNoSvc
			EndIf
	EndSwitch
	$__g_aCCFB_Sess[$__g_iCCFB_Cur][$iCol] = $vValue
	Return 1
EndFunc   ;==>_CCFB_SetOption

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetOption
; Description ...: Reads an option of the current session (names as in _CCFB_SetOption, the password is not returned).
; ===============================================================================================================================
Func _CCFB_GetOption($sOption)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_GetOption: no session", ""))
	Local $iCol = __CCFB_OptionCol($sOption)
	If $iCol < 0 Or $iCol = $__CCFB_S_PASS Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "_CCFB_GetOption: unknown option " & $sOption, ""))
	Return $__g_aCCFB_Sess[$__g_iCCFB_Cur][$iCol]
EndFunc   ;==>_CCFB_GetOption

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_ClearCache
; Description ...: Discards the cached, unchanging values of a session (type of internet connection,
;                  guest WLAN number, click-to-dial phones, TR-064 action lists).
; Parameters ....: $iHandle - session handle (default = current session)
; Remarks .......: The UDF calls this itself on _CCFB_Reboot, _CCFB_WaitForBox, _CCFB_TR064_GetServices(True) and when
;                  host, user or password are changed. Only needed manually if the configuration of the box is changed elsewhere
;                  while the script is running (e.g. new phone, guest access set up again).
; ===============================================================================================================================
Func _CCFB_ClearCache($iHandle = Default)
	If $iHandle = Default Then $iHandle = $__g_iCCFB_Cur
	If Not __CCFB_ValidHandle($iHandle) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $aNoCache[0][2]
	$__g_aCCFB_Sess[$iHandle][$__CCFB_S_CACHE] = $aNoCache
	Return 1
EndFunc   ;==>_CCFB_ClearCache

; Read a value from the session cache; @error = 1 if not present
Func __CCFB_CacheGet($sKey)
	Local $aCache = $__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_CACHE]
	If Not IsArray($aCache) Then Return SetError(1, 0, "")
	For $i = 0 To UBound($aCache) - 1
		If $aCache[$i][0] == $sKey Then Return $aCache[$i][1]
	Next
	Return SetError(1, 0, "")
EndFunc   ;==>__CCFB_CacheGet

; Write a value to the session cache (an existing key is overwritten)
Func __CCFB_CacheSet($sKey, $vValue)
	Local $aCache = $__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_CACHE]
	If Not IsArray($aCache) Then
		Local $aNew[0][2]
		$aCache = $aNew
	EndIf
	For $i = 0 To UBound($aCache) - 1
		If $aCache[$i][0] == $sKey Then
			$aCache[$i][1] = $vValue
			$__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_CACHE] = $aCache
			Return $vValue
		EndIf
	Next
	ReDim $aCache[UBound($aCache) + 1][2]
	$aCache[UBound($aCache) - 1][0] = $sKey
	$aCache[UBound($aCache) - 1][1] = $vValue
	$__g_aCCFB_Sess[$__g_iCCFB_Cur][$__CCFB_S_CACHE] = $aCache
	_CCFB_Log("Cache: " & $sKey & " stored", $CCFB_LOG_DEBUG)
	Return $vValue
EndFunc   ;==>__CCFB_CacheSet

Func __CCFB_OptionCol($sOption)
	Switch StringLower($sOption)
		Case "host"
			Return $__CCFB_S_HOST
		Case "user", "username"
			Return $__CCFB_S_USER
		Case "password"
			Return $__CCFB_S_PASS
		Case "https", "webhttps"
			Return $__CCFB_S_WEBHTTPS
		Case "webport"
			Return $__CCFB_S_WEBPORT
		Case "tr064port"
			Return $__CCFB_S_TR64PORT
		Case "tr064sslport"
			Return $__CCFB_S_TR64SSLPORT
		Case "tr064tls"
			Return $__CCFB_S_TR64TLS
		Case "ignorecerterrors", "ignorecert"
			Return $__CCFB_S_IGNORECERT
		Case "timeout"
			Return $__CCFB_S_TIMEOUT
		Case "tr064auth"
			Return $__CCFB_S_TR64AUTH
		Case "autorelogin"
			Return $__CCFB_S_AUTORELOGIN
		Case "maxblockwait"
			Return $__CCFB_S_MAXBLOCKWAIT
	EndSwitch
	Return -1
EndFunc   ;==>__CCFB_OptionCol

Func __CCFB_ValidHandle($iHandle)
	If Not IsInt($iHandle) And Not IsNumber($iHandle) Then Return False
	$iHandle = Int($iHandle)
	If $iHandle < 1 Or $iHandle >= UBound($__g_aCCFB_Sess) Then Return False
	Return ($__g_aCCFB_Sess[$iHandle][$__CCFB_S_INUSE] = True)
EndFunc   ;==>__CCFB_ValidHandle

Func __CCFB_S($iCol)
	Return $__g_aCCFB_Sess[$__g_iCCFB_Cur][$iCol]
EndFunc   ;==>__CCFB_S

Func __CCFB_SSet($iCol, $vValue)
	$__g_aCCFB_Sess[$__g_iCCFB_Cur][$iCol] = $vValue
EndFunc   ;==>__CCFB_SSet

#EndRegion Sessions

#Region Helper functions (encoding, XML, arrays)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_UrlEncode
; Description ...: URL-encodes a text (UTF-8, RFC 3986). Spaces become %20.
; ===============================================================================================================================
Func _CCFB_UrlEncode($sText)
	Local $bData = StringToBinary($sText, $SB_UTF8)
	Local $iLen = BinaryLen($bData), $sOut = "", $iByte
	For $i = 1 To $iLen
		$iByte = Int(BinaryMid($bData, $i, 1))
		If ($iByte >= 48 And $iByte <= 57) Or ($iByte >= 65 And $iByte <= 90) Or ($iByte >= 97 And $iByte <= 122) Or _
				$iByte = 45 Or $iByte = 46 Or $iByte = 95 Or $iByte = 126 Then
			$sOut &= Chr($iByte)
		Else
			$sOut &= "%" & Hex($iByte, 2)
		EndIf
	Next
	Return $sOut
EndFunc   ;==>_CCFB_UrlEncode

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_UrlDecode
; Description ...: Decodes a URL-encoded text (UTF-8, "+" becomes a space).
; ===============================================================================================================================
Func _CCFB_UrlDecode($sText)
	$sText = StringReplace($sText, "+", " ", 0, $STR_CASESENSE)
	Local $aParts = StringSplit($sText, "%", $STR_NOCOUNT)
	Local $bOut = StringToBinary($aParts[0], $SB_UTF8)
	For $i = 1 To UBound($aParts) - 1
		If StringRegExp($aParts[$i], "^[0-9A-Fa-f]{2}") Then
			$bOut = Binary($bOut) & Binary("0x" & StringLeft($aParts[$i], 2)) & StringToBinary(StringTrimLeft($aParts[$i], 2), $SB_UTF8)
		Else
			$bOut = Binary($bOut) & StringToBinary("%" & $aParts[$i], $SB_UTF8)
		EndIf
	Next
	Return BinaryToString($bOut, $SB_UTF8)
EndFunc   ;==>_CCFB_UrlDecode

; Escape XML special characters
Func __CCFB_XmlEscape($sText)
	$sText = StringReplace($sText, "&", "&amp;", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "<", "&lt;", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, ">", "&gt;", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, '"', "&quot;", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "'", "&apos;", 0, $STR_CASESENSE)
	Return $sText
EndFunc   ;==>__CCFB_XmlEscape

; Resolve XML entities (&lt; &gt; &quot; &apos; &#NNN; &#xHH; &amp;)
Func __CCFB_XmlUnescape($sText)
	If Not StringInStr($sText, "&") Then Return $sText
	$sText = StringReplace($sText, "&lt;", "<", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "&gt;", ">", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "&quot;", '"', 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "&apos;", "'", 0, $STR_CASESENSE)
	Local $aM = StringRegExp($sText, "&#(x[0-9A-Fa-f]+|[0-9]+);", $STR_REGEXPARRAYGLOBALMATCH)
	If Not @error Then
		For $i = 0 To UBound($aM) - 1
			Local $iCode = (StringLeft($aM[$i], 1) = "x") ? Dec(StringTrimLeft($aM[$i], 1)) : Int($aM[$i])
			$sText = StringReplace($sText, "&#" & $aM[$i] & ";", ChrW($iCode), 0, $STR_CASESENSE)
		Next
	EndIf
	$sText = StringReplace($sText, "&amp;", "&", 0, $STR_CASESENSE)
	Return $sText
EndFunc   ;==>__CCFB_XmlUnescape

; Content of the first element <sTag ...>...</...> or "" for <sTag/>; @error = 1 if not present
Func __CCFB_XmlGet($sXml, $sTag, $bUnescape = True)
	Local $sT = __CCFB_RegExEsc($sTag)
	Local $aM = StringRegExp($sXml, "(?is)<" & $sT & "(?:\s[^>]*?)?(/>|>(.*?)</" & $sT & "\s*>)", $STR_REGEXPARRAYMATCH)
	If @error Then
		; tolerant variant for incorrectly closed tags
		$aM = StringRegExp($sXml, "(?is)<" & $sT & "(?:\s[^>]*?)?(/>|>([^<]*)<)", $STR_REGEXPARRAYMATCH)
		If @error Then Return SetError(1, 0, "")
	EndIf
	If $aM[0] = "/>" Or UBound($aM) < 2 Then Return ""
	Return $bUnescape ? __CCFB_XmlUnescape($aM[1]) : $aM[1]
EndFunc   ;==>__CCFB_XmlGet

; Read an attribute from a tag: <tag attr="value">
Func __CCFB_XmlAttr($sTagText, $sAttr)
	Local $aM = StringRegExp($sTagText, '(?is)\b' & __CCFB_RegExEsc($sAttr) & '\s*=\s*"([^"]*)"', $STR_REGEXPARRAYMATCH)
	If @error Then
		$aM = StringRegExp($sTagText, "(?is)\b" & __CCFB_RegExEsc($sAttr) & "\s*=\s*'([^']*)'", $STR_REGEXPARRAYMATCH)
		If @error Then
			$aM = StringRegExp($sTagText, "(?is)\b" & __CCFB_RegExEsc($sAttr) & "\s*=\s*([^\s>/]+)", $STR_REGEXPARRAYMATCH)
			If @error Then Return SetError(1, 0, "")
		EndIf
	EndIf
	Return __CCFB_XmlUnescape($aM[0])
EndFunc   ;==>__CCFB_XmlAttr

; All blocks <sTag ...>...</sTag> as 1D array (incl. opening tag so attributes remain readable)
Func __CCFB_XmlBlocks($sXml, $sTag)
	Local $sT = __CCFB_RegExEsc($sTag)
	Local $aM = StringRegExp($sXml, "(?is)(<" & $sT & "(?:\s[^>]*)?>.*?</" & $sT & "\s*>|<" & $sT & "(?:\s[^>]*)?/>)", $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then
		Local $aEmpty[0]
		Return SetError(1, 0, $aEmpty)
	EndIf
	Return $aM
EndFunc   ;==>__CCFB_XmlBlocks

; Convert a list of XML elements to a 2D array. $sFields = "Field1|Field2|..." (row 0 contains the column names)
Func __CCFB_XmlListToArray($sXml, $sItemTag, $sFields)
	Local $aFields = StringSplit($sFields, "|", $STR_NOCOUNT)
	Local $aItems = __CCFB_XmlBlocks($sXml, $sItemTag)
	Local $aOut[UBound($aItems) + 1][UBound($aFields)]
	For $j = 0 To UBound($aFields) - 1
		$aOut[0][$j] = $aFields[$j]
	Next
	For $i = 0 To UBound($aItems) - 1
		For $j = 0 To UBound($aFields) - 1
			If StringLeft($aFields[$j], 1) = "@" Then
				Local $sOpen = StringRegExpReplace($aItems[$i], "(?s)^(<[^>]*>).*$", "$1")
				$aOut[$i + 1][$j] = __CCFB_XmlAttr($sOpen, StringTrimLeft($aFields[$j], 1))
			Else
				$aOut[$i + 1][$j] = __CCFB_XmlGet($aItems[$i], $aFields[$j])
			EndIf
		Next
	Next
	Return $aOut
EndFunc   ;==>__CCFB_XmlListToArray

Func __CCFB_RegExEsc($sText)
	Return StringRegExpReplace($sText, "([\\\.\^\$\|\[\]\(\)\{\}\*\+\?\-#])", "\\$1")
EndFunc   ;==>__CCFB_RegExEsc

; JSON: read a simple value of a key (string/number/bool/null). For complex parsing use a JSON UDF.
; $iOccurrence = n-th occurrence. @error = 1 if not found.
Func __CCFB_JsonGet($sJson, $sKey, $iOccurrence = 1)
	; a single group only: non-participating groups would shift the pairing for global matches
	Local $aM = StringRegExp($sJson, '(?s)"' & __CCFB_RegExEsc($sKey) & '"\s*:\s*("(?:[^"\\]|\\.)*"|-?[0-9.eE+]+|true|false|null)', $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return SetError(1, 0, "")
	If $iOccurrence < 1 Or $iOccurrence > UBound($aM) Then Return SetError(1, 0, "")
	Local $sVal = $aM[$iOccurrence - 1]
	If StringLeft($sVal, 1) = '"' Then Return __CCFB_JsonUnescape(StringMid($sVal, 2, StringLen($sVal) - 2))
	Return $sVal
EndFunc   ;==>__CCFB_JsonGet

Func __CCFB_JsonUnescape($sText)
	If Not StringInStr($sText, "\") Then Return $sText
	Local $aM = StringRegExp($sText, "\\u([0-9A-Fa-f]{4})", $STR_REGEXPARRAYGLOBALMATCH)
	If Not @error Then
		For $i = 0 To UBound($aM) - 1
			$sText = StringReplace($sText, "\u" & $aM[$i], ChrW(Dec($aM[$i])), 0, $STR_NOCASESENSE)
		Next
	EndIf
	$sText = StringReplace($sText, '\"', '"', 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "\/", "/", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "\n", @LF, 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "\r", @CR, 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "\t", @TAB, 0, $STR_CASESENSE)
	$sText = StringReplace($sText, "\\", "\", 0, $STR_CASESENSE)
	Return $sText
EndFunc   ;==>__CCFB_JsonUnescape

Func __CCFB_JsonEscape($sText)
	$sText = StringReplace($sText, "\", "\\", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, '"', '\"', 0, $STR_CASESENSE)
	$sText = StringReplace($sText, @CR, "\r", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, @LF, "\n", 0, $STR_CASESENSE)
	$sText = StringReplace($sText, @TAB, "\t", 0, $STR_CASESENSE)
	Return $sText
EndFunc   ;==>__CCFB_JsonEscape

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetValue
; Description ...: Reads the value for a name from a 2D result array [Name][Value] (e.g. from _CCFB_TR064_Call).
; Parameters ....: $aResult - 2D array with column 0 = name, column 1 = value
;                  $sName   - name to look for (case-insensitive; "New" may be omitted)
;                  $vDefault- return value if not found (@error = 1)
; ===============================================================================================================================
Func _CCFB_GetValue($aResult, $sName, $vDefault = "")
	If Not IsArray($aResult) Or UBound($aResult, 0) <> 2 Then Return SetError(1, 0, $vDefault)
	For $i = 0 To UBound($aResult) - 1
		If $aResult[$i][0] = $sName Or $aResult[$i][0] = "New" & $sName Then Return $aResult[$i][1]
	Next
	Return SetError(1, 0, $vDefault)
EndFunc   ;==>_CCFB_GetValue

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_ArrayToString
; Description ...: Converts a 2D result array to text "Name = Value" per line (handy for MsgBox/ConsoleWrite).
; ===============================================================================================================================
Func _CCFB_ArrayToString($aResult, $sSep = " = ")
	If Not IsArray($aResult) Then Return String($aResult)
	Local $sOut = ""
	If UBound($aResult, 0) = 1 Then
		For $i = 0 To UBound($aResult) - 1
			$sOut &= $aResult[$i] & @CRLF
		Next
		Return $sOut
	EndIf
	For $i = 0 To UBound($aResult) - 1
		Local $sLine = ""
		For $j = 0 To UBound($aResult, 2) - 1
			$sLine &= ($j = 0 ? "" : (($j = 1 And UBound($aResult, 2) = 2) ? $sSep : " | ")) & $aResult[$i][$j]
		Next
		$sOut &= $sLine & @CRLF
	Next
	Return $sOut
EndFunc   ;==>_CCFB_ArrayToString

; Create a parameter array (2D [Name][Value]) from name/value pairs: __CCFB_Params("a", 1, "b", 2)
Func __CCFB_Params($s1 = Default, $v1 = "", $s2 = Default, $v2 = "", $s3 = Default, $v3 = "", $s4 = Default, $v4 = "", _
		$s5 = Default, $v5 = "", $s6 = Default, $v6 = "", $s7 = Default, $v7 = "", $s8 = Default, $v8 = "", $s9 = Default, $v9 = "", _
		$s10 = Default, $v10 = "", $s11 = Default, $v11 = "", $s12 = Default, $v12 = "")
	Local $aOut[0][2], $sName
	For $i = 1 To 12
		$sName = Eval("s" & $i)
		If $sName = Default Then ExitLoop
		ReDim $aOut[UBound($aOut) + 1][2]
		$aOut[UBound($aOut) - 1][0] = $sName
		$aOut[UBound($aOut) - 1][1] = Eval("v" & $i)
	Next
	Return $aOut
EndFunc   ;==>__CCFB_Params

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Args
; Description ...: Public variant of __CCFB_Params: creates a 2D argument array from up to 12 name/value pairs.
; Example .......: _CCFB_TR064_Call("WLANConfiguration1", "SetEnable", _CCFB_Args("NewEnable", 1))
; ===============================================================================================================================
Func _CCFB_Args($s1 = Default, $v1 = "", $s2 = Default, $v2 = "", $s3 = Default, $v3 = "", $s4 = Default, $v4 = "", _
		$s5 = Default, $v5 = "", $s6 = Default, $v6 = "", $s7 = Default, $v7 = "", $s8 = Default, $v8 = "", $s9 = Default, $v9 = "", _
		$s10 = Default, $v10 = "", $s11 = Default, $v11 = "", $s12 = Default, $v12 = "")
	Return __CCFB_Params($s1, $v1, $s2, $v2, $s3, $v3, $s4, $v4, $s5, $v5, $s6, $v6, $s7, $v7, $s8, $v8, $s9, $v9, $s10, $v10, $s11, $v11, $s12, $v12)
EndFunc   ;==>_CCFB_Args

; Join parameters (2D array or ready-made string) to "a=1&b=2"
Func __CCFB_BuildQuery($vParams, $bEncode = True)
	If Not IsArray($vParams) Then Return String($vParams)
	If UBound($vParams, 0) <> 2 Then Return ""
	Local $sOut = ""
	For $i = 0 To UBound($vParams) - 1
		If $vParams[$i][0] = "" Then ContinueLoop
		$sOut &= ($sOut = "" ? "" : "&") & ($bEncode ? _CCFB_UrlEncode($vParams[$i][0]) & "=" & _CCFB_UrlEncode($vParams[$i][1]) : $vParams[$i][0] & "=" & $vParams[$i][1])
	Next
	Return $sOut
EndFunc   ;==>__CCFB_BuildQuery

Func __CCFB_Bool($vValue)
	If IsBool($vValue) Then Return $vValue ? 1 : 0
	If IsNumber($vValue) Then Return ($vValue <> 0) ? 1 : 0
	Local $s = StringLower(StringStripWS(String($vValue), 3))
	Return ($s = "1" Or $s = "on" Or $s = "true" Or $s = "yes" Or $s = "ja") ? 1 : 0
EndFunc   ;==>__CCFB_Bool

Func __CCFB_HexToBin($sHex)
	If Mod(StringLen($sHex), 2) <> 0 Or Not StringRegExp($sHex, "^[0-9A-Fa-f]*$") Then Return SetError(1, 0, Binary(""))
	Return Binary("0x" & $sHex)
EndFunc   ;==>__CCFB_HexToBin

Func __CCFB_BinToHexLower($bData)
	Return StringLower(StringTrimLeft(String(Binary($bData)), 2))
EndFunc   ;==>__CCFB_BinToHexLower

Func __CCFB_MD5Hex($vData)
	Local $bHash = _Crypt_HashData($vData, $CALG_MD5)
	If @error Then Return SetError(1, 0, "")
	Return __CCFB_BinToHexLower($bHash)
EndFunc   ;==>__CCFB_MD5Hex

#EndRegion Helper functions (encoding, XML, arrays)

#Region HTTP

; Base URL of the web interface of the current session
Func __CCFB_WebBase()
	Local $bTLS = __CCFB_S($__CCFB_S_WEBHTTPS)
	Local $iPort = __CCFB_S($__CCFB_S_WEBPORT)
	Local $sPort = (($bTLS And $iPort = 443) Or ((Not $bTLS) And $iPort = 80)) ? "" : ":" & $iPort
	Return ($bTLS ? "https://" : "http://") & __CCFB_S($__CCFB_S_HOST) & $sPort
EndFunc   ;==>__CCFB_WebBase

; Base URL of the TR-064 service of the current session
Func __CCFB_TR64Base()
	If __CCFB_S($__CCFB_S_TR64TLS) Then Return "https://" & __CCFB_S($__CCFB_S_HOST) & ":" & __CCFB_S($__CCFB_S_TR64SSLPORT)
	Return "http://" & __CCFB_S($__CCFB_S_HOST) & ":" & __CCFB_S($__CCFB_S_TR64PORT)
EndFunc   ;==>__CCFB_TR64Base

; #INTERNAL_USE_ONLY# ===========================================================================================================
; Name ..........: __CCFB_HttpRaw
; Description ...: Performs an HTTP request via WinHttp.WinHttpRequest.5.1 and returns the response body as binary.
; Parameters ....: $sMethod   - "GET", "POST", "PUT", "DELETE"
;                  $sUrl      - complete URL
;                  $vBody     - string (sent as UTF-8) or binary
;                  $sHeaders  - additional headers, separated by @CRLF ("Name: Value")
;                  $sDigUser/$sDigPass - if set: HTTP authentication (digest/basic) by WinHTTP
; Return values .: Binary, @extended = HTTP status. @error = $CCFB_ERR_HTTP on connection errors.
; ===============================================================================================================================
Func __CCFB_HttpRaw($sMethod, $sUrl, $vBody = "", $sHeaders = "", $sDigUser = "", $sDigPass = "")
	Local $oErrHandler = ObjEvent("AutoIt.Error", "__CCFB_ComErrFunc")
	#forceref $oErrHandler
	$__g_iCCFB_ComErr = 0
	$__g_sCCFB_ComErrText = ""
	$__g_iCCFB_LastStatus = 0
	$__g_sCCFB_LastHeaders = ""

	Local $iTimeout = 15000, $bIgnoreCert = True
	If __CCFB_ValidHandle($__g_iCCFB_Cur) Then
		$iTimeout = __CCFB_S($__CCFB_S_TIMEOUT)
		$bIgnoreCert = __CCFB_S($__CCFB_S_IGNORECERT)
	EndIf

	Local $oHttp = ObjCreate("WinHttp.WinHttpRequest.5.1")
	If Not IsObj($oHttp) Then Return SetError($CCFB_ERR_HTTP, 0, __CCFB_Err($CCFB_ERR_HTTP, 0, "WinHttp.WinHttpRequest.5.1 not available", Binary("")))

	_CCFB_Log($sMethod & " " & __CCFB_MaskUrl($sUrl), $CCFB_LOG_DEBUG)
	$oHttp.Open($sMethod, $sUrl, False)
	If $__g_iCCFB_ComErr Then Return SetError($CCFB_ERR_HTTP, 0, __CCFB_Err($CCFB_ERR_HTTP, 0, "HTTP Open failed: " & $__g_sCCFB_ComErrText, Binary("")))
	$oHttp.SetTimeouts($iTimeout, $iTimeout, $iTimeout, $iTimeout)
	If $bIgnoreCert And StringLeft($sUrl, 8) = "https://" Then $oHttp.Option(4) = 0x3300 ; SslErrorIgnoreFlags: ignore certificate errors
	$oHttp.Option(0) = $__g_sCCFB_UserAgent       ; WinHttpRequestOption_UserAgentString
	; options are not critical (e.g. partly not implemented under Wine) -> only log errors here
	If $__g_iCCFB_ComErr Then
		_CCFB_Log("HTTP option not set: " & $__g_sCCFB_ComErrText, $CCFB_LOG_DEBUG)
		$__g_iCCFB_ComErr = 0
		$__g_sCCFB_ComErrText = ""
	EndIf
	If $sDigUser <> "" Then
		$oHttp.SetCredentials($sDigUser, $sDigPass, 0) ; HTTPREQUEST_SETCREDENTIALS_FOR_SERVER
		If $__g_iCCFB_ComErr Then Return SetError($CCFB_ERR_HTTP, 0, __CCFB_Err($CCFB_ERR_HTTP, 0, "HTTP credentials could not be set: " & $__g_sCCFB_ComErrText, Binary("")))
	EndIf

	If $sHeaders <> "" Then
		Local $aH = StringSplit(StringStripCR($sHeaders), @LF, $STR_NOCOUNT)
		For $i = 0 To UBound($aH) - 1
			Local $iPos = StringInStr($aH[$i], ":")
			If $iPos > 1 Then $oHttp.SetRequestHeader(StringStripWS(StringLeft($aH[$i], $iPos - 1), 3), StringStripWS(StringMid($aH[$i], $iPos + 1), 3))
		Next
	EndIf

	If IsBinary($vBody) Then
		If BinaryLen($vBody) > 0 Then
			$oHttp.Send($vBody)
		Else
			$oHttp.Send()
		EndIf
	ElseIf $vBody <> "" Then
		$oHttp.Send(StringToBinary($vBody, $SB_UTF8))
	Else
		$oHttp.Send()
	EndIf
	If $__g_iCCFB_ComErr Then Return SetError($CCFB_ERR_HTTP, 0, __CCFB_Err($CCFB_ERR_HTTP, 0, "No connection to " & __CCFB_MaskUrl($sUrl) & " - " & $__g_sCCFB_ComErrText, Binary("")))

	$__g_iCCFB_LastStatus = $oHttp.Status
	$__g_sCCFB_LastHeaders = $oHttp.GetAllResponseHeaders()
	Local $bBody = $oHttp.ResponseBody
	If $__g_iCCFB_ComErr Or Not IsBinary($bBody) Then $bBody = Binary("")
	_CCFB_Log("HTTP " & $__g_iCCFB_LastStatus & ", " & BinaryLen($bBody) & " Bytes", $CCFB_LOG_DEBUG)
	Return SetError(0, $__g_iCCFB_LastStatus, $bBody)
EndFunc   ;==>__CCFB_HttpRaw

; Like __CCFB_HttpRaw, but returns text (UTF-8 decoded); @extended = HTTP status
Func __CCFB_Http($sMethod, $sUrl, $vBody = "", $sHeaders = "", $sDigUser = "", $sDigPass = "")
	Local $bBody = __CCFB_HttpRaw($sMethod, $sUrl, $vBody, $sHeaders, $sDigUser, $sDigPass)
	Local $iErr = @error, $iExt = @extended
	Local $sText = BinaryToString($bBody, $SB_UTF8)
	$__g_sCCFB_LastResponse = $sText
	Return SetError($iErr, $iExt, $sText)
EndFunc   ;==>__CCFB_Http

; Mask SIDs/passwords in URLs for the log
Func __CCFB_MaskUrl($sUrl)
	Return StringRegExpReplace($sUrl, "(?i)((?:^|[?&])(?:sid|password|response)=)[^&]*", "$1***")
EndFunc   ;==>__CCFB_MaskUrl

; Read a response header
Func __CCFB_GetHeader($sName, $sHeaders = Default)
	If $sHeaders = Default Then $sHeaders = $__g_sCCFB_LastHeaders
	Local $aM = StringRegExp($sHeaders, "(?im)^" & __CCFB_RegExEsc($sName) & ":\s*(.*?)\s*$", $STR_REGEXPARRAYMATCH)
	If @error Then Return SetError(1, 0, "")
	Return $aM[0]
EndFunc   ;==>__CCFB_GetHeader

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_BoxReady
; Description ...: Checks via ping whether the box is reachable (second attempt after $iWait ms).
; ===============================================================================================================================
Func _CCFB_BoxReady($iWait = 2000)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $sHost = __CCFB_S($__CCFB_S_HOST)
	If Ping($sHost, 2000) > 0 Then Return 1
	Sleep($iWait)
	If Ping($sHost, 2000) > 0 Then Return 1
	; ping may be filtered: HTTP test
	__CCFB_HttpRaw("GET", __CCFB_TR64Base() & "/tr64desc.xml")
	If Not @error And $__g_iCCFB_LastStatus = 200 Then Return 1
	Return SetError($CCFB_ERR_HTTP, 0, 0)
EndFunc   ;==>_CCFB_BoxReady

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetBoxInfoXML
; Description ...: Reads /jason_boxinfo.xml (no login required): model, firmware, annex, language ...
; Return values .: 2D array [Name][Value] (e.g. Name, HW, Version, Revision, Serial, OEM, Lang, Annex, Lab, Country)
;                  With $bRaw = True the XML is returned.
; ===============================================================================================================================
Func _CCFB_GetBoxInfoXML($bRaw = False)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_GetBoxInfoXML: no session", ""))
	Local $sXml = __CCFB_Http("GET", __CCFB_WebBase() & "/jason_boxinfo.xml")
	If @error Or Not StringInStr($sXml, "BoxInfo") Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "jason_boxinfo.xml not readable", ""))
	If $bRaw Then Return $sXml
	Local $aM = StringRegExp($sXml, "(?s)<j:([A-Za-z]+)>(.*?)</j:\1>", $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "jason_boxinfo.xml: unexpected format", ""))
	Local $aOut[UBound($aM) / 2][2]
	For $i = 0 To UBound($aOut) - 1
		$aOut[$i][0] = $aM[$i * 2]
		$aOut[$i][1] = __CCFB_XmlUnescape($aM[$i * 2 + 1])
	Next
	Return $aOut
EndFunc   ;==>_CCFB_GetBoxInfoXML

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetSystemStatus
; Description ...: Reads /cgi-bin/system_status (no login required) and splits the text.
; Return values .: 2D array [Name][Value]: Model, Annex, Uptime (hours), Restarts, Hash, Status, Unknown, Firmware, Revision, Branding
;                  With $bRaw = True the raw text is returned.
; Remarks .......: Format according to community documentation "Modell-Annex-Laufzeit-Neustarts-Hash-Status-?-Firmware-Revision-Branding".
; ===============================================================================================================================
Func _CCFB_GetSystemStatus($bRaw = False)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_GetSystemStatus: no session", ""))
	Local $sText = __CCFB_Http("GET", __CCFB_WebBase() & "/cgi-bin/system_status")
	If @error Then Return SetError(@error, @extended, "")
	$sText = StringStripWS(StringRegExpReplace($sText, "(?i)</?(html|body)>", ""), 3)
	If $bRaw Then Return $sText
	; the model itself may contain hyphens -> split from the right
	Local $aParts = StringSplit($sText, "-", $STR_NOCOUNT)
	Local $aNames[10] = ["Model", "Annex", "Uptime", "Restarts", "Hash", "Status", "Unknown", "Firmware", "Revision", "Branding"]
	Local $aOut[10][2]
	If UBound($aParts) < 10 Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "system_status: unexpected format: " & $sText, ""))
	Local $iExtra = UBound($aParts) - 10, $sModel = ""
	For $i = 0 To $iExtra
		$sModel &= ($i = 0 ? "" : "-") & $aParts[$i]
	Next
	$aOut[0][0] = $aNames[0]
	$aOut[0][1] = $sModel
	For $i = 1 To 9
		$aOut[$i][0] = $aNames[$i]
		$aOut[$i][1] = $aParts[$i + $iExtra]
	Next
	Return $aOut
EndFunc   ;==>_CCFB_GetSystemStatus

#EndRegion HTTP

#Region Login / Session-ID (login_sid.lua?version=2)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Login
; Description ...: Logs in to the web interface of the current session and creates a session ID (SID).
;                  Procedure according to the AVM/FRITZ! Technical Note "Session-ID" (2021 edition):
;                  - FRITZ!OS 7.24 or newer: PBKDF2-HMAC-SHA256 (Challenge "2$iter1$salt1$iter2$salt2")
;                  - older firmware or if PBKDF2 is not available on the PC: MD5 procedure
; Syntax ........: _CCFB_Login([$sUser = Default [, $sPassword = Default]])
; Parameters ....: $sUser     - user name (default = from _CCFB_Open). Empty = most recently logged-in user of the box
;                  $sPassword - password (default = from _CCFB_Open)
; Return values .: Success - SID (16 hex characters)
;                  Failure - "", @error = $CCFB_ERR_LOGIN (@extended = BlockTime in seconds if locked)
;                           or $CCFB_ERR_HTTP (@extended = HTTP status)
; Remarks .......: The SID is valid for 20 minutes and is extended on use. Please call _CCFB_Logout() at the end,
;                  as the number of simultaneous sessions of the box is limited.
; ===============================================================================================================================
Func _CCFB_Login($sUser = Default, $sPassword = Default)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "_CCFB_Login: no session (call _CCFB_Open)", ""))
	If $sUser <> Default Then _CCFB_SetOption("User", $sUser)
	If $sPassword <> Default Then _CCFB_SetOption("Password", $sPassword)

	Local $sXml = __CCFB_Http("GET", __CCFB_WebBase() & "/login_sid.lua?version=2")
	If @error Then Return SetError($CCFB_ERR_HTTP, @extended, __CCFB_Err($CCFB_ERR_HTTP, @extended, "Login: box not reachable (" & __CCFB_WebBase() & ")", ""))
	If Not StringInStr($sXml, "<SessionInfo>") Then Return SetError($CCFB_ERR_LOGIN, 0, __CCFB_Err($CCFB_ERR_LOGIN, 0, "Login: login_sid.lua does not return SessionInfo XML (HTTP " & $__g_iCCFB_LastStatus & ")", ""))

	Local $sChallenge = __CCFB_XmlGet($sXml, "Challenge")
	Local $iBlock = Int(__CCFB_XmlGet($sXml, "BlockTime"))
	Local $sLoginUser = __CCFB_S($__CCFB_S_USER)
	If $sLoginUser = "" Then $sLoginUser = __CCFB_PickUser($sXml)
	__CCFB_SSet($__CCFB_S_LOGINUSER, $sLoginUser)

	Local $sResponse = "", $sLoginPath = "/login_sid.lua?version=2"
	If StringLeft($sChallenge, 2) = "2$" Then
		$sResponse = _CCFB_CalcResponsePBKDF2($sChallenge, __CCFB_S($__CCFB_S_PASS))
		If @error Then
			; PBKDF2 not available on this system -> request MD5 challenge (without version=2)
			_CCFB_Log("PBKDF2 not available, using MD5 procedure", $CCFB_LOG_INFO)
			$sXml = __CCFB_Http("GET", __CCFB_WebBase() & "/login_sid.lua")
			If @error Then Return SetError($CCFB_ERR_HTTP, @extended, __CCFB_Err($CCFB_ERR_HTTP, @extended, "Login: login_sid.lua not reachable", ""))
			$sChallenge = __CCFB_XmlGet($sXml, "Challenge")
			$iBlock = Int(__CCFB_XmlGet($sXml, "BlockTime"))
			$sResponse = _CCFB_CalcResponseMD5($sChallenge, __CCFB_S($__CCFB_S_PASS))
			$sLoginPath = "/login_sid.lua"
		Else
			_CCFB_Log("Login with PBKDF2", $CCFB_LOG_VERBOSE)
		EndIf
	ElseIf $sChallenge <> "" Then
		_CCFB_Log("Login with MD5 (older firmware)", $CCFB_LOG_VERBOSE)
		$sResponse = _CCFB_CalcResponseMD5($sChallenge, __CCFB_S($__CCFB_S_PASS))
	Else
		Return SetError($CCFB_ERR_LOGIN, 0, __CCFB_Err($CCFB_ERR_LOGIN, 0, "Login: no challenge received", ""))
	EndIf
	If $sResponse = "" Then Return SetError($CCFB_ERR_CRYPTO, 0, __CCFB_Err($CCFB_ERR_CRYPTO, 0, "Login: response could not be calculated", ""))

	If $iBlock > 0 Then
		If $iBlock > __CCFB_S($__CCFB_S_MAXBLOCKWAIT) Then Return SetError($CCFB_ERR_LOGIN, $iBlock, __CCFB_Err($CCFB_ERR_LOGIN, $iBlock, "Login locked: another " & $iBlock & " seconds (BlockTime)", ""))
		_CCFB_Log("Login lock active, waiting " & $iBlock & " seconds", $CCFB_LOG_INFO)
		Sleep($iBlock * 1000)
	EndIf

	Local $sBody = "username=" & _CCFB_UrlEncode($sLoginUser) & "&response=" & _CCFB_UrlEncode($sResponse)
	$sXml = __CCFB_Http("POST", __CCFB_WebBase() & $sLoginPath, $sBody, "Content-Type: application/x-www-form-urlencoded")
	If @error Then Return SetError($CCFB_ERR_HTTP, @extended, __CCFB_Err($CCFB_ERR_HTTP, @extended, "Login: POST failed", ""))
	Local $sSID = __CCFB_XmlGet($sXml, "SID")
	If $sSID = "" Or $sSID = "0000000000000000" Then
		__CCFB_SSet($__CCFB_S_SID, "0000000000000000")
		Return SetError($CCFB_ERR_LOGIN, Int(__CCFB_XmlGet($sXml, "BlockTime")), __CCFB_Err($CCFB_ERR_LOGIN, Int(__CCFB_XmlGet($sXml, "BlockTime")), "Login failed: wrong user (" & $sLoginUser & ") or wrong password", ""))
	EndIf
	__CCFB_SSet($__CCFB_S_SID, $sSID)
	__CCFB_SSet($__CCFB_S_RIGHTS, __CCFB_ParseRights($sXml))
	_CCFB_Log("Login OK as '" & $sLoginUser & "', rights: " & __CCFB_S($__CCFB_S_RIGHTS), $CCFB_LOG_VERBOSE)
	Return SetError(0, 0, $sSID)
EndFunc   ;==>_CCFB_Login

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_LoginViaTR064
; Description ...: Creates a web interface SID via TR-064 (DeviceConfig:X_AVM-DE_CreateUrlSID) instead of login_sid.lua.
;                  Useful if TR-064 is used anyway. The SID can be used for data.lua/AHA.
; Return values .: Success - SID, failure - "" and @error
; ===============================================================================================================================
Func _CCFB_LoginViaTR064()
	Local $aRes = _CCFB_TR064_Call("DeviceConfig1", "X_AVM-DE_CreateUrlSID")
	If @error Then Return SetError(@error, @extended, "")
	Local $sVal = _CCFB_GetValue($aRes, "NewX_AVM-DE_UrlSID")
	Local $sSID = StringRegExpReplace($sVal, "(?i)^.*sid=([0-9a-f]+).*$", "$1")
	If Not StringRegExp($sSID, "^[0-9a-fA-F]{16}$") Or $sSID = "0000000000000000" Then Return SetError($CCFB_ERR_LOGIN, 0, __CCFB_Err($CCFB_ERR_LOGIN, 0, "CreateUrlSID did not return a valid SID: " & $sVal, ""))
	__CCFB_SSet($__CCFB_S_SID, $sSID)
	__CCFB_SSet($__CCFB_S_RIGHTS, "")
	Return $sSID
EndFunc   ;==>_CCFB_LoginViaTR064

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Logout
; Description ...: Logs out the current SID (login_sid.lua?version=2 with logout).
; Return values .: 1 = logged out (or was not logged in), 0 = error
; ===============================================================================================================================
Func _CCFB_Logout()
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $sSID = __CCFB_S($__CCFB_S_SID)
	If $sSID = "0000000000000000" Or $sSID = "" Then Return 1
	Local $sXml = __CCFB_Http("POST", __CCFB_WebBase() & "/login_sid.lua?version=2", "logout=1&sid=" & $sSID, "Content-Type: application/x-www-form-urlencoded")
	Local $iErr = @error
	__CCFB_SSet($__CCFB_S_SID, "0000000000000000")
	__CCFB_SSet($__CCFB_S_RIGHTS, "")
	If $iErr Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "Logout: box not reachable", 0))
	If __CCFB_XmlGet($sXml, "SID") <> "0000000000000000" Then Return SetError($CCFB_ERR_FAILED, 0, __CCFB_Err($CCFB_ERR_FAILED, 0, "Logout: box did not discard the SID", 0))
	_CCFB_Log("Logout OK", $CCFB_LOG_VERBOSE)
	Return 1
EndFunc   ;==>_CCFB_Logout

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_IsLoggedIn
; Description ...: Asks the box whether the current SID is still valid (and thereby extends it).
; Return values .: 1 = valid, 0 = invalid/not logged in
; ===============================================================================================================================
Func _CCFB_IsLoggedIn()
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $sSID = __CCFB_S($__CCFB_S_SID)
	If $sSID = "0000000000000000" Or $sSID = "" Then Return 0
	Local $sXml = __CCFB_Http("POST", __CCFB_WebBase() & "/login_sid.lua?version=2", "sid=" & $sSID, "Content-Type: application/x-www-form-urlencoded")
	If @error Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, 0)
	Local $sNew = __CCFB_XmlGet($sXml, "SID")
	If $sNew = "" Or $sNew = "0000000000000000" Then
		__CCFB_SSet($__CCFB_S_SID, "0000000000000000")
		Return 0
	EndIf
	Local $sRights = __CCFB_ParseRights($sXml)
	If $sRights <> "" Then __CCFB_SSet($__CCFB_S_RIGHTS, $sRights)
	Return 1
EndFunc   ;==>_CCFB_IsLoggedIn

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetSID / _CCFB_SetSID
; Description ...: Read or set the SID of the current session (e.g. to adopt an externally created SID).
; ===============================================================================================================================
Func _CCFB_GetSID()
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, "0000000000000000")
	Return __CCFB_S($__CCFB_S_SID)
EndFunc   ;==>_CCFB_GetSID

Func _CCFB_SetSID($sSID)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	If $sSID = "" Then $sSID = "0000000000000000"
	__CCFB_SSet($__CCFB_S_SID, $sSID)
	Return 1
EndFunc   ;==>_CCFB_SetSID

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetRights
; Description ...: Returns the rights of the current SID as 2D array [Name][Access] (access 1 = read, 2 = read+write).
;                  Typical names: BoxAdmin, Phone, NAS, HomeAuto, App, Dial
; ===============================================================================================================================
Func _CCFB_GetRights()
	Local $aOut[0][2]
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, $aOut)
	Local $sRights = __CCFB_S($__CCFB_S_RIGHTS)
	If $sRights = "" Then Return $aOut
	Local $aPairs = StringSplit($sRights, "|", $STR_NOCOUNT)
	ReDim $aOut[UBound($aPairs)][2]
	For $i = 0 To UBound($aPairs) - 1
		Local $aKV = StringSplit($aPairs[$i], "=", $STR_NOCOUNT)
		$aOut[$i][0] = $aKV[0]
		$aOut[$i][1] = (UBound($aKV) > 1) ? Int($aKV[1]) : 0
	Next
	Return $aOut
EndFunc   ;==>_CCFB_GetRights

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_HasRight
; Description ...: Checks whether the SID has a right. $iMin = 1 (read) or 2 (write). Returns True/False.
; ===============================================================================================================================
Func _CCFB_HasRight($sRight, $iMin = 1)
	Local $aR = _CCFB_GetRights()
	For $i = 0 To UBound($aR) - 1
		If $aR[$i][0] = $sRight Then Return ($aR[$i][1] >= $iMin)
	Next
	Return False
EndFunc   ;==>_CCFB_HasRight

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetUserList
; Description ...: Returns the users that the box shows on its login page (home network only, if enabled).
; Return values .: 2D array [UserName][last] (last = 1 for the most recently logged-in user)
; ===============================================================================================================================
Func _CCFB_GetUserList()
	Local $aOut[0][2]
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, $aOut)
	Local $sXml = __CCFB_Http("GET", __CCFB_WebBase() & "/login_sid.lua?version=2")
	If @error Then Return SetError($CCFB_ERR_HTTP, @extended, $aOut)
	Local $aUsers = __CCFB_XmlBlocks($sXml, "User")
	ReDim $aOut[UBound($aUsers)][2]
	For $i = 0 To UBound($aUsers) - 1
		$aOut[$i][0] = __CCFB_XmlGet($aUsers[$i], "User")
		$aOut[$i][1] = Int(__CCFB_XmlAttr(StringRegExpReplace($aUsers[$i], "(?s)^(<[^>]*>).*$", "$1"), "last"))
	Next
	Return $aOut
EndFunc   ;==>_CCFB_GetUserList

; Select a user from the Users list: last=1, otherwise first entry, otherwise ""
Func __CCFB_PickUser($sXml)
	Local $aUsers = __CCFB_XmlBlocks($sXml, "User")
	If UBound($aUsers) = 0 Then Return ""
	For $i = 0 To UBound($aUsers) - 1
		If Int(__CCFB_XmlAttr(StringRegExpReplace($aUsers[$i], "(?s)^(<[^>]*>).*$", "$1"), "last")) = 1 Then Return __CCFB_XmlGet($aUsers[$i], "User")
	Next
	Return __CCFB_XmlGet($aUsers[0], "User")
EndFunc   ;==>__CCFB_PickUser

; Read rights from SessionInfo XML as "Name=Access|..."
Func __CCFB_ParseRights($sXml)
	Local $sRights = __CCFB_XmlGet($sXml, "Rights", False)
	If @error Or $sRights = "" Then Return ""
	Local $aN = StringRegExp($sRights, "(?s)<Name>(.*?)</Name>\s*<Access>(\d+)</Access>", $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return ""
	Local $sOut = ""
	For $i = 0 To UBound($aN) - 1 Step 2
		$sOut &= ($sOut = "" ? "" : "|") & $aN[$i] & "=" & $aN[$i + 1]
	Next
	Return $sOut
EndFunc   ;==>__CCFB_ParseRights

; Makes sure a SID exists (logs in if necessary)
Func __CCFB_EnsureSID()
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	If __CCFB_S($__CCFB_S_SID) <> "0000000000000000" And __CCFB_S($__CCFB_S_SID) <> "" Then Return 1
	If Not __CCFB_S($__CCFB_S_AUTORELOGIN) Then Return SetError($CCFB_ERR_NOTLOGGEDIN, 0, __CCFB_Err($CCFB_ERR_NOTLOGGEDIN, 0, "Not logged in (call _CCFB_Login)", 0))
	_CCFB_Login()
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>__CCFB_EnsureSID

; Log in again after a rejected request (only once, if AutoRelogin is active)
Func __CCFB_Relogin()
	If Not __CCFB_S($__CCFB_S_AUTORELOGIN) Then Return 0
	_CCFB_Log("SID invalid - logging in again", $CCFB_LOG_INFO)
	__CCFB_SSet($__CCFB_S_SID, "0000000000000000")
	_CCFB_Login()
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>__CCFB_Relogin

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CalcResponsePBKDF2
; Description ...: Calculates the login response for a PBKDF2 challenge "2$<iter1>$<salt1>$<iter2>$<salt2>".
;                  hash1    = PBKDF2-HMAC-SHA256(password (UTF-8), salt1, iter1)
;                  response = salt2 & "$" & hex(PBKDF2-HMAC-SHA256(hash1, salt2, iter2))
; Return values .: Response string, on failure "" and @error = $CCFB_ERR_CRYPTO or $CCFB_ERR_PARAM
; Remarks .......: Uses BCryptDeriveKeyPBKDF2 from bcrypt.dll (Windows 7 or newer).
; ===============================================================================================================================
Func _CCFB_CalcResponsePBKDF2($sChallenge, $sPassword)
	Local $aParts = StringSplit($sChallenge, "$", $STR_NOCOUNT)
	If UBound($aParts) < 5 Or $aParts[0] <> "2" Then Return SetError($CCFB_ERR_PARAM, 0, "")
	Local $iIter1 = Int($aParts[1]), $iIter2 = Int($aParts[3])
	Local $bSalt1 = __CCFB_HexToBin($aParts[2])
	If @error Then Return SetError($CCFB_ERR_PARAM, 1, "")
	Local $bSalt2 = __CCFB_HexToBin($aParts[4])
	If @error Then Return SetError($CCFB_ERR_PARAM, 2, "")
	Local $bHash1 = __CCFB_PBKDF2_SHA256(StringToBinary($sPassword, $SB_UTF8), $bSalt1, $iIter1)
	If @error Then Return SetError($CCFB_ERR_CRYPTO, @extended, "")
	Local $bHash2 = __CCFB_PBKDF2_SHA256($bHash1, $bSalt2, $iIter2)
	If @error Then Return SetError($CCFB_ERR_CRYPTO, @extended, "")
	Return $aParts[4] & "$" & __CCFB_BinToHexLower($bHash2)
EndFunc   ;==>_CCFB_CalcResponsePBKDF2

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CalcResponseMD5
; Description ...: Calculates the login response using the MD5 procedure (FRITZ!OS 5.50 to 7.2x):
;                  response = challenge & "-" & md5(UTF-16LE(challenge & "-" & password)), characters > 255 become "."
; ===============================================================================================================================
Func _CCFB_CalcResponseMD5($sChallenge, $sPassword)
	Local $sPw = StringRegExpReplace($sPassword, "[^\x{0000}-\x{00FF}]", ".")
	Local $sHash = __CCFB_MD5Hex(StringToBinary($sChallenge & "-" & $sPw, $SB_UTF16LE))
	If @error Then Return SetError($CCFB_ERR_CRYPTO, 0, "")
	Return $sChallenge & "-" & $sHash
EndFunc   ;==>_CCFB_CalcResponseMD5

; PBKDF2-HMAC-SHA256 with 32-byte result via bcrypt.dll
Func __CCFB_PBKDF2_SHA256($bPassword, $bSalt, $iIterations)
	If $iIterations < 1 Then Return SetError(1, 0, Binary(""))
	Local $aRet = DllCall("bcrypt.dll", "long", "BCryptOpenAlgorithmProvider", "handle*", 0, "wstr", "SHA256", "ptr", 0, "ulong", 0x00000008) ; BCRYPT_ALG_HANDLE_HMAC_FLAG
	If @error Or $aRet[0] <> 0 Then Return SetError(2, @error ? @error : $aRet[0], Binary(""))
	Local $hAlg = $aRet[1]
	Local $iPwLen = BinaryLen($bPassword), $iSaltLen = BinaryLen($bSalt)
	Local $tPw = DllStructCreate("byte[" & ($iPwLen > 0 ? $iPwLen : 1) & "]")
	If $iPwLen > 0 Then DllStructSetData($tPw, 1, $bPassword)
	Local $tSalt = DllStructCreate("byte[" & ($iSaltLen > 0 ? $iSaltLen : 1) & "]")
	If $iSaltLen > 0 Then DllStructSetData($tSalt, 1, $bSalt)
	Local $tOut = DllStructCreate("byte[32]")
	$aRet = DllCall("bcrypt.dll", "long", "BCryptDeriveKeyPBKDF2", "handle", $hAlg, "struct*", $tPw, "ulong", $iPwLen, _
			"struct*", $tSalt, "ulong", $iSaltLen, "uint64", $iIterations, "struct*", $tOut, "ulong", 32, "ulong", 0)
	Local $iErr = @error, $iStatus = ($iErr ? 0 : $aRet[0])
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	If $iErr Or $iStatus <> 0 Then Return SetError(3, $iErr ? $iErr : $iStatus, Binary(""))
	Return DllStructGetData($tOut, 1)
EndFunc   ;==>__CCFB_PBKDF2_SHA256

#EndRegion Login / Session-ID (login_sid.lua?version=2)

#Region TR-064 core

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_GetServices
; Description ...: Reads the service description /tr64desc.xml of the box (no login required) and returns the services.
; Parameters ....: $bReload - True = read again instead of using the cache
; Return values .: 2D-Array [Name][ServiceType][ControlURL][SCPDURL]
;                  Name = last part of the serviceId, e.g. "DeviceInfo1", "WLANConfiguration2", "X_AVM-DE_OnTel1"
; ===============================================================================================================================
Func _CCFB_TR064_GetServices($bReload = False)
	Local $aEmpty[0][4]
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "TR-064: no session", $aEmpty))
	Local $aSvc = __CCFB_S($__CCFB_S_SERVICES)
	If Not $bReload And IsArray($aSvc) And UBound($aSvc) > 0 Then Return $aSvc

	If $bReload Then _CCFB_ClearCache()
	Local $sXml = __CCFB_Http("GET", __CCFB_TR64Base() & "/tr64desc.xml")
	If @error Or $__g_iCCFB_LastStatus <> 200 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "TR-064: tr64desc.xml not readable (TR-064 enabled in the box? Home Network > Network > Network Settings > 'Allow access for applications')", $aEmpty))
	Local $aBlocks = __CCFB_XmlBlocks($sXml, "service")
	If UBound($aBlocks) = 0 Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "TR-064: no services in tr64desc.xml", $aEmpty))
	Local $aOut[UBound($aBlocks)][4]
	For $i = 0 To UBound($aBlocks) - 1
		Local $sId = __CCFB_XmlGet($aBlocks[$i], "serviceId")
		Local $aId = StringSplit($sId, ":", $STR_NOCOUNT)
		$aOut[$i][0] = $aId[UBound($aId) - 1]
		$aOut[$i][1] = __CCFB_XmlGet($aBlocks[$i], "serviceType")
		$aOut[$i][2] = __CCFB_XmlGet($aBlocks[$i], "controlURL")
		$aOut[$i][3] = __CCFB_XmlGet($aBlocks[$i], "SCPDURL")
	Next
	__CCFB_SSet($__CCFB_S_SERVICES, $aOut)
	_CCFB_Log("TR-064: " & UBound($aOut) & " services found", $CCFB_LOG_VERBOSE)
	Return $aOut
EndFunc   ;==>_CCFB_TR064_GetServices

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_HasService
; Description ...: Checks whether the box offers a TR-064 service (name as in _CCFB_TR064_GetServices or ServiceType).
; ===============================================================================================================================
Func _CCFB_TR064_HasService($sService)
	Return (__CCFB_TR064_Resolve($sService) >= 0)
EndFunc   ;==>_CCFB_TR064_HasService

; Resolve a service: "Hosts1", "Hosts" (= Hosts1), "WLANConfiguration:2", "urn:dslforum-org:service:Hosts:1"
Func __CCFB_TR064_Resolve($sService)
	Local $aSvc = _CCFB_TR064_GetServices()
	If @error Then Return SetError(@error, @extended, -1)
	Local $sTry = StringReplace($sService, ":", "")
	For $i = 0 To UBound($aSvc) - 1
		If $aSvc[$i][0] = $sService Or $aSvc[$i][0] = $sTry Then Return $i
	Next
	For $i = 0 To UBound($aSvc) - 1
		If $aSvc[$i][0] = $sService & "1" Then Return $i
	Next
	For $i = 0 To UBound($aSvc) - 1
		If $aSvc[$i][1] = $sService Then Return $i
	Next
	Return SetError($CCFB_ERR_NOSERVICE, 0, -1)
EndFunc   ;==>__CCFB_TR064_Resolve

; User name for TR-064: session user, otherwise the one determined at web login, otherwise the last one used according to the box
Func __CCFB_TR064_User()
	Local $sUser = __CCFB_S($__CCFB_S_USER)
	If $sUser <> "" Then Return $sUser
	If __CCFB_S($__CCFB_S_LOGINUSER) <> "" Then Return __CCFB_S($__CCFB_S_LOGINUSER)
	; LANConfigSecurity:X_AVM-DE_GetUserList does not require a login
	Local $iIdx = __CCFB_TR064_Resolve("LANConfigSecurity1")
	If $iIdx >= 0 Then
		Local $aSvc = __CCFB_S($__CCFB_S_SERVICES)
		Local $sResp = __CCFB_TR064_Send($aSvc[$iIdx][1], $aSvc[$iIdx][2], "X_AVM-DE_GetUserList", "", "")
		Local $sList = __CCFB_XmlUnescape(__CCFB_XmlGet($sResp, "NewX_AVM-DE_UserList", False))
		Local $aM = StringRegExp($sList, '(?is)<(\w+)[^>]*last_user\s*=\s*"1"[^>]*>([^<]*)<', $STR_REGEXPARRAYMATCH)
		If Not @error Then
			$sUser = __CCFB_XmlUnescape($aM[1])
		Else
			$aM = StringRegExp($sList, '(?is)<(\w+)[^>]*last_user[^>]*>([^<]*)<', $STR_REGEXPARRAYMATCH)
			If Not @error Then $sUser = __CCFB_XmlUnescape($aM[1])
		EndIf
	EndIf
	If $sUser = "" Then
		Local $aUsers = _CCFB_GetUserList()
		For $i = 0 To UBound($aUsers) - 1
			If $aUsers[$i][1] = 1 Or $sUser = "" Then $sUser = $aUsers[$i][0]
		Next
	EndIf
	If $sUser <> "" Then
		__CCFB_SSet($__CCFB_S_LOGINUSER, $sUser)
		_CCFB_Log("TR-064: using user '" & $sUser & "'", $CCFB_LOG_VERBOSE)
	EndIf
	Return $sUser
EndFunc   ;==>__CCFB_TR064_User

; Build and send the SOAP envelope; returns the raw response (text), @extended = HTTP status
Func __CCFB_TR064_Send($sServiceType, $sControlURL, $sAction, $sArgsXml, $sHeaderXml, $sDigUser = "", $sDigPass = "")
	Local $sBody = '<?xml version="1.0" encoding="utf-8"?>' & _
			'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' & _
			($sHeaderXml <> "" ? "<s:Header>" & $sHeaderXml & "</s:Header>" : "") & _
			'<s:Body><u:' & $sAction & ' xmlns:u="' & $sServiceType & '">' & $sArgsXml & '</u:' & $sAction & '></s:Body></s:Envelope>'
	Local $sHeaders = 'Content-Type: text/xml; charset="utf-8"' & @CRLF & 'SOAPACTION: "' & $sServiceType & '#' & $sAction & '"'
	Local $sResp = __CCFB_Http("POST", __CCFB_TR64Base() & $sControlURL, $sBody, $sHeaders, $sDigUser, $sDigPass)
	Return SetError(@error, @extended, $sResp)
EndFunc   ;==>__CCFB_TR064_Send

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_Call
; Description ...: Calls any TR-064 action. Basis of all TR-064 convenience functions of the UDF.
; Syntax ........: _CCFB_TR064_Call($sService, $sAction [, $aArgs = Default])
; Parameters ....: $sService - service name, e.g. "DeviceInfo1", "WLANConfiguration3", "X_AVM-DE_TAM1" (a missing 1 is
;                              added) or the full ServiceType
;                  $sAction  - action name according to the AVM docs, e.g. "GetInfo", "X_AVM-DE_DialNumber"
;                  $aArgs    - input arguments as 2D array [Name][Value] (e.g. via _CCFB_Args("NewIndex", 0))
; Return values .: Success - 2D array [Name][Value] of the output arguments (may have 0 rows)
;                  Failure - empty 2D array and @error:
;                           $CCFB_ERR_TR064   - @extended = UPnP error code (401 unknown action, 402 wrong arguments,
;                                               501 action failed, 606 not authorized, 713/714 index/entry
;                                               invalid, 820 internal error, 866-868 two-factor confirmation required)
;                           $CCFB_ERR_NOSERVICE, $CCFB_ERR_HTTP, $CCFB_ERR_LOGIN
; Remarks .......: Authentication according to option "TR064Auth": content level authentication (default) or HTTP digest.
; ===============================================================================================================================
Func _CCFB_TR064_Call($sService, $sAction, $aArgs = Default)
	Local $aOut[0][2]
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "TR-064: no session", $aOut))
	Local $iIdx = __CCFB_TR064_Resolve($sService)
	If $iIdx < 0 Then
		If @error = $CCFB_ERR_NOSERVICE Then Return SetError($CCFB_ERR_NOSERVICE, 0, __CCFB_Err($CCFB_ERR_NOSERVICE, 0, "TR-064: service '" & $sService & "' is not offered by this box", $aOut))
		Return SetError(@error, @extended, $aOut)
	EndIf
	Local $aSvc = __CCFB_S($__CCFB_S_SERVICES)
	Local $sType = $aSvc[$iIdx][1], $sCtrl = $aSvc[$iIdx][2]

	Local $sArgsXml = ""
	If IsArray($aArgs) And UBound($aArgs, 0) = 2 Then
		For $i = 0 To UBound($aArgs) - 1
			$sArgsXml &= "<" & $aArgs[$i][0] & ">" & __CCFB_XmlEscape(String($aArgs[$i][1])) & "</" & $aArgs[$i][0] & ">"
		Next
	EndIf
	_CCFB_Log("TR-064: " & $aSvc[$iIdx][0] & "#" & $sAction, $CCFB_LOG_VERBOSE)

	Local $sResp, $sPass = __CCFB_S($__CCFB_S_PASS), $sUser = ""
	If __CCFB_S($__CCFB_S_TR64AUTH) = $CCFB_TR064AUTH_HTTPDIGEST Then
		If $sPass <> "" Then $sUser = __CCFB_TR064_User()
		$sResp = __CCFB_TR064_Send($sType, $sCtrl, $sAction, $sArgsXml, "", $sUser, $sPass)
		If @error Then Return SetError(@error, @extended, $aOut)
	Else
		If $sPass <> "" Then $sUser = __CCFB_TR064_User()
		Local $sHdr = "", $iAuthFails = 0
		For $iTry = 1 To 3
			$sHdr = ""
			If $sPass <> "" Then
				If __CCFB_S($__CCFB_S_NONCE) <> "" Then
					Local $sAuth = __CCFB_MD5Hex(StringToBinary(__CCFB_MD5Hex(StringToBinary($sUser & ":" & __CCFB_S($__CCFB_S_REALM) & ":" & $sPass, $SB_UTF8)) & ":" & __CCFB_S($__CCFB_S_NONCE), $SB_UTF8))
					$sHdr = '<h:ClientAuth xmlns:h="http://soap-authentication.org/digest/2001/10/" s:mustUnderstand="1">' & _
							"<Nonce>" & __CCFB_S($__CCFB_S_NONCE) & "</Nonce><Auth>" & $sAuth & "</Auth><UserID>" & __CCFB_XmlEscape($sUser) & _
							"</UserID><Realm>" & __CCFB_XmlEscape(__CCFB_S($__CCFB_S_REALM)) & "</Realm></h:ClientAuth>"
				Else
					$sHdr = '<h:InitChallenge xmlns:h="http://soap-authentication.org/digest/2001/10/" s:mustUnderstand="1">' & _
							"<UserID>" & __CCFB_XmlEscape($sUser) & "</UserID></h:InitChallenge>"
				EndIf
			EndIf
			$sResp = __CCFB_TR064_Send($sType, $sCtrl, $sAction, $sArgsXml, $sHdr)
			If @error Then Return SetError(@error, @extended, $aOut)
			; Remember the new nonce (Challenge or NextChallenge)
			Local $sNonce = __CCFB_XmlGet($sResp, "Nonce")
			If $sNonce <> "" Then
				__CCFB_SSet($__CCFB_S_NONCE, $sNonce)
				Local $sRealm = __CCFB_XmlGet($sResp, "Realm")
				If $sRealm <> "" Then __CCFB_SSet($__CCFB_S_REALM, $sRealm)
			EndIf
			; Not authenticated -> send again with (new) nonce
			If $sPass <> "" And StringRegExp($sResp, "(?is)<(?:\w+:)?Challenge\b") And Not StringRegExp($sResp, "(?is)<(?:\w+:)?NextChallenge\b") And _
					StringRegExp($sResp, "(?i)<Status>\s*Unauthenticated\s*</Status>") Then
				; InitChallenge -> now answer with the nonce; first rejected ClientAuth -> nonce had expired, try again
				If StringInStr($sHdr, "InitChallenge") Then ContinueLoop
				$iAuthFails += 1
				If $iAuthFails < 2 And $iTry < 3 Then ContinueLoop
				__CCFB_SSet($__CCFB_S_NONCE, "")
				Return SetError($CCFB_ERR_LOGIN, 401, __CCFB_Err($CCFB_ERR_LOGIN, 401, "TR-064: authentication rejected (check user '" & $sUser & "' / password)", $aOut))
			EndIf
			ExitLoop
		Next
	EndIf

	Local $iHttp = $__g_iCCFB_LastStatus
	; SOAP-Fault?
	If StringRegExp($sResp, "(?is)<(?:\w+:)?Fault\b|<errorCode>") Then
		Local $iCode = Int(__CCFB_XmlGet($sResp, "errorCode"))
		Local $sDesc = __CCFB_XmlGet($sResp, "errorDescription")
		If $iCode = 503 And StringInStr($sDesc, "Auth") Then Return SetError($CCFB_ERR_LOGIN, 401, __CCFB_Err($CCFB_ERR_LOGIN, 401, "TR-064: authentication failed (" & $sDesc & ")", $aOut))
		Return SetError($CCFB_ERR_TR064, $iCode, __CCFB_Err($CCFB_ERR_TR064, $iCode, "TR-064 " & $aSvc[$iIdx][0] & "#" & $sAction & ": error " & $iCode & " " & $sDesc & __CCFB_TR064_ErrText($iCode), $aOut))
	EndIf
	If $iHttp = 401 Then Return SetError($CCFB_ERR_LOGIN, 401, __CCFB_Err($CCFB_ERR_LOGIN, 401, "TR-064: HTTP 401 - not authorized (check user/password)", $aOut))
	If $iHttp <> 200 Then Return SetError($CCFB_ERR_HTTP, $iHttp, __CCFB_Err($CCFB_ERR_HTTP, $iHttp, "TR-064 " & $sAction & ": HTTP " & $iHttp, $aOut))

	Local $aBody = StringRegExp($sResp, "(?is)<(?:[\w\-]+:)?" & __CCFB_RegExEsc($sAction) & "Response\b[^>]*>(.*?)</(?:[\w\-]+:)?" & __CCFB_RegExEsc($sAction) & "Response\s*>", $STR_REGEXPARRAYMATCH)
	If @error Then
		; empty response <u:XResponse/> ?
		If StringRegExp($sResp, "(?is)<(?:[\w\-]+:)?" & __CCFB_RegExEsc($sAction) & "Response\b[^>]*/>") Then Return SetError(0, 0, $aOut)
		Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "TR-064 " & $sAction & ": response could not be parsed", $aOut))
	EndIf
	; both groups always participate (otherwise the pairing shifts for <X/>): group 2 = "/>" or ">Value</X>"
	Local $aM = StringRegExp($aBody[0], "(?is)<([A-Za-z_][\w\-\.]*)\s*(/>|>.*?</\1\s*>)", $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return SetError(0, 0, $aOut)
	ReDim $aOut[UBound($aM) / 2][2]
	For $i = 0 To UBound($aOut) - 1
		$aOut[$i][0] = $aM[$i * 2]
		Local $sV = $aM[$i * 2 + 1]
		If $sV = "/>" Then
			$aOut[$i][1] = ""
		Else
			$sV = StringTrimLeft($sV, 1)
			$aOut[$i][1] = __CCFB_XmlUnescape(StringLeft($sV, StringInStr($sV, "</", $STR_CASESENSE, -1) - 1))
		EndIf
	Next
	Return SetError(0, 0, $aOut)
EndFunc   ;==>_CCFB_TR064_Call

; Get a single output argument of an action (convenience)
Func __CCFB_TR064_Get($sService, $sAction, $sOutArg, $aArgs = Default)
	Local $aRes = _CCFB_TR064_Call($sService, $sAction, $aArgs)
	If @error Then Return SetError(@error, @extended, "")
	Local $vVal = _CCFB_GetValue($aRes, $sOutArg)
	If @error Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "TR-064 " & $sAction & ": value " & $sOutArg & " missing", ""))
	Return $vVal
EndFunc   ;==>__CCFB_TR064_Get

; Action without return value: 1 = OK, 0 = error
Func __CCFB_TR064_Do($sService, $sAction, $aArgs = Default)
	_CCFB_TR064_Call($sService, $sAction, $aArgs)
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>__CCFB_TR064_Do

Func __CCFB_TR064_ErrText($iCode)
	Switch $iCode
		Case 401
			Return " (unknown action)"
		Case 402
			Return " (invalid arguments)"
		Case 501
			Return " (action failed)"
		Case 600
			Return " (invalid argument)"
		Case 606
			Return " (action not allowed - check user rights)"
		Case 713
			Return " (invalid index)"
		Case 714
			Return " (no such entry)"
		Case 820
			Return " (internal error)"
		Case 866
			Return " (two-factor confirmation required, see X_AVM-DE_Auth)"
		Case 867
			Return " (two-factor confirmation blocked)"
		Case 868
			Return " (two-factor confirmation already in progress)"
	EndSwitch
	Return ""
EndFunc   ;==>__CCFB_TR064_ErrText

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_GetActions
; Description ...: Reads the SCPD description of a service and returns its actions including arguments.
; Return values .: 2D array [Action][input arguments (separated by ",")][output arguments]
; Remarks .......: The result is cached per session (see _CCFB_ClearCache).
; ===============================================================================================================================
Func _CCFB_TR064_GetActions($sService)
	Local $aOut[0][3]
	Local $iIdx = __CCFB_TR064_Resolve($sService)
	If $iIdx < 0 Then Return SetError($CCFB_ERR_NOSERVICE, 0, __CCFB_Err($CCFB_ERR_NOSERVICE, 0, "TR-064: service '" & $sService & "' not available", $aOut))
	Local $aSvc = __CCFB_S($__CCFB_S_SERVICES)
	Local $aCached = __CCFB_CacheGet("scpd:" & $aSvc[$iIdx][0])
	If Not @error Then Return $aCached
	Local $sXml = __CCFB_Http("GET", __CCFB_TR64Base() & $aSvc[$iIdx][3])
	If @error Or $__g_iCCFB_LastStatus <> 200 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "TR-064: SCPD not readable", $aOut))
	Local $aActions = __CCFB_XmlBlocks($sXml, "action")
	ReDim $aOut[UBound($aActions)][3]
	For $i = 0 To UBound($aActions) - 1
		$aOut[$i][0] = __CCFB_XmlGet($aActions[$i], "name")
		Local $aArgs = __CCFB_XmlBlocks($aActions[$i], "argument"), $sIn = "", $sOutArgs = ""
		For $j = 0 To UBound($aArgs) - 1
			If StringLower(__CCFB_XmlGet($aArgs[$j], "direction")) = "in" Then
				$sIn &= ($sIn = "" ? "" : ",") & __CCFB_XmlGet($aArgs[$j], "name")
			Else
				$sOutArgs &= ($sOutArgs = "" ? "" : ",") & __CCFB_XmlGet($aArgs[$j], "name")
			EndIf
		Next
		$aOut[$i][1] = $sIn
		$aOut[$i][2] = $sOutArgs
	Next
	__CCFB_CacheSet("scpd:" & $aSvc[$iIdx][0], $aOut)
	Return $aOut
EndFunc   ;==>_CCFB_TR064_GetActions

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_GetUrl
; Description ...: Loads a URL or path returned by TR-064 (call list, phonebook, host list ...) as text.
; Parameters ....: $sUrlOrPath - complete URL or path ("/devicehostlist.lua?sid=...")
;                  $sAddParams - additional URL parameters ("days=7&max=20")
;                  $bAuth      - True = send HTTP digest with the session credentials
;                  $bBinary    - True = return binary instead of text
; ===============================================================================================================================
Func _CCFB_TR064_GetUrl($sUrlOrPath, $sAddParams = "", $bAuth = False, $bBinary = False)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "no session", ""))
	Local $sUrl = $sUrlOrPath
	If StringLeft($sUrl, 1) = "/" Then $sUrl = __CCFB_TR64Base() & $sUrl
	If $sAddParams <> "" Then $sUrl &= (StringInStr($sUrl, "?") ? "&" : "?") & $sAddParams
	Local $sUser = "", $sPass = ""
	If $bAuth Then
		$sPass = __CCFB_S($__CCFB_S_PASS)
		$sUser = __CCFB_TR064_User()
	EndIf
	If $bBinary Then
		Local $bData = __CCFB_HttpRaw("GET", $sUrl, "", "", $sUser, $sPass)
		If @error Or $__g_iCCFB_LastStatus <> 200 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "Download failed: " & __CCFB_MaskUrl($sUrl), Binary("")))
		Return $bData
	EndIf
	Local $sText = __CCFB_Http("GET", $sUrl, "", "", $sUser, $sPass)
	If @error Or $__g_iCCFB_LastStatus <> 200 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "Download failed: " & __CCFB_MaskUrl($sUrl), ""))
	Return $sText
EndFunc   ;==>_CCFB_TR064_GetUrl

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_UseTLS
; Description ...: Switches TR-064 to HTTPS. The port is determined via DeviceInfo:GetSecurityPort (no login required).
; Parameters ....: $bEnable - True = HTTPS (port from GetSecurityPort), False = HTTP port 49000
; ===============================================================================================================================
Func _CCFB_TR064_UseTLS($bEnable = True)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	If Not $bEnable Then
		__CCFB_SSet($__CCFB_S_TR64TLS, False)
		Return 1
	EndIf
	__CCFB_SSet($__CCFB_S_TR64TLS, False)
	Local $iPort = Int(__CCFB_TR064_Get("DeviceInfo1", "GetSecurityPort", "NewSecurityPort"))
	If $iPort > 0 Then __CCFB_SSet($__CCFB_S_TR64SSLPORT, $iPort)
	__CCFB_SSet($__CCFB_S_TR64TLS, True)
	__CCFB_SSet($__CCFB_S_NONCE, "")
	Return 1
EndFunc   ;==>_CCFB_TR064_UseTLS

#EndRegion TR-064 core

#Region TR-064 System

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetDeviceInfo
; Description ...: DeviceInfo:GetInfo - manufacturer, model, serial number, firmware (NewSoftwareVersion), uptime (NewUpTime) ...
; Return values .: 2D array [Name][Value]
; ===============================================================================================================================
Func _CCFB_GetDeviceInfo()
	Local $aRes = _CCFB_TR064_Call("DeviceInfo1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetDeviceInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetFirmwareVersion
; Description ...: Firmware version according to TR-064, e.g. "164.08.20". With $bShort = True only the part after the first dot ("08.20").
; ===============================================================================================================================
Func _CCFB_GetFirmwareVersion($bShort = False)
	Local $sVer = __CCFB_TR064_Get("DeviceInfo1", "GetInfo", "NewSoftwareVersion")
	If @error Then Return SetError(@error, @extended, "")
	If $bShort And StringInStr($sVer, ".") Then Return StringMid($sVer, StringInStr($sVer, ".") + 1)
	Return $sVer
EndFunc   ;==>_CCFB_GetFirmwareVersion

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetDeviceLog
; Description ...: Event log of the box (DeviceInfo:GetDeviceLog) as text, newest entries first.
; ===============================================================================================================================
Func _CCFB_GetDeviceLog()
	Local $sLog = __CCFB_TR064_Get("DeviceInfo1", "GetDeviceLog", "NewDeviceLog")
	Return SetError(@error, @extended, $sLog)
EndFunc   ;==>_CCFB_GetDeviceLog

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Reboot
; Description ...: Restarts the box (DeviceConfig:Reboot). The box is not reachable for a few minutes afterwards.
; Remarks .......: The web SID is discarded. Call _CCFB_Login() again after the restart.
; ===============================================================================================================================
Func _CCFB_Reboot()
	Local $iRet = __CCFB_TR064_Do("DeviceConfig1", "Reboot")
	If @error Then Return SetError(@error, @extended, 0)
	__CCFB_SSet($__CCFB_S_SID, "0000000000000000")
	__CCFB_SSet($__CCFB_S_NONCE, "")
	_CCFB_ClearCache()
	Return $iRet
EndFunc   ;==>_CCFB_Reboot

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WaitForBox
; Description ...: Waits until the box (e.g. after a restart) responds via TR-064 again.
; Parameters ....: $iTimeoutSec - maximum waiting time (default 300 s), $iInitialDelaySec - initial delay before polling (default 30 s)
; Return values .: 1 = box reachable, 0 = timeout
; ===============================================================================================================================
Func _CCFB_WaitForBox($iTimeoutSec = 300, $iInitialDelaySec = 30)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, 0)
	Local $hTimer = TimerInit()
	Sleep($iInitialDelaySec * 1000)
	While TimerDiff($hTimer) < $iTimeoutSec * 1000
		__CCFB_HttpRaw("GET", __CCFB_TR64Base() & "/tr64desc.xml")
		If Not @error And $__g_iCCFB_LastStatus = 200 Then
			Local $aEmpty[0][4]
			__CCFB_SSet($__CCFB_S_SERVICES, $aEmpty)
			__CCFB_SSet($__CCFB_S_NONCE, "")
			_CCFB_ClearCache()
			Return 1
		EndIf
		Sleep(5000)
	WEnd
	Return SetError($CCFB_ERR_HTTP, 0, 0)
EndFunc   ;==>_CCFB_WaitForBox

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetTimeInfo / _CCFB_SetNTPServers
; Description ...: Time settings (Time:GetInfo, e.g. NewCurrentLocalTime, NewNTPServer1) or set NTP servers.
; ===============================================================================================================================
Func _CCFB_GetTimeInfo()
	Local $aRes = _CCFB_TR064_Call("Time1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetTimeInfo

Func _CCFB_SetNTPServers($sServer1, $sServer2 = "")
	Local $iRet = __CCFB_TR064_Do("Time1", "SetNTPServers", __CCFB_Params("NewNTPServer1", $sServer1, "NewNTPServer2", $sServer2))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_SetNTPServers

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_FirmwareGetInfo
; Description ...: UserInterface:GetInfo - NewUpgradeAvailable (0/1), NewX_AVM-DE_Version (available version),
;                  NewX_AVM-DE_InfoURL, NewX_AVM-DE_UpdateState ...
; ===============================================================================================================================
Func _CCFB_FirmwareGetInfo()
	Local $aRes = _CCFB_TR064_Call("UserInterface1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_FirmwareGetInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_FirmwareUpdate
; Description ...: Starts the firmware update from the internet (UserInterface:X_AVM-DE_DoUpdate), if one is available.
; Return values .: 2D array with NewUpgradeAvailable and NewX_AVM-DE_UpdateState
; Remarks .......: The box restarts afterwards. Only call deliberately!
; ===============================================================================================================================
Func _CCFB_FirmwareUpdate()
	Local $aRes = _CCFB_TR064_Call("UserInterface1", "X_AVM-DE_DoUpdate")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_FirmwareUpdate

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetCurrentUser
; Description ...: LANConfigSecurity:X_AVM-DE_GetCurrentUser - user TR-064 works with, and its rights (XML).
; ===============================================================================================================================
Func _CCFB_GetCurrentUser()
	Local $aRes = _CCFB_TR064_Call("LANConfigSecurity1", "X_AVM-DE_GetCurrentUser")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetCurrentUser

#EndRegion TR-064 System

#Region TR-064 Internet / WAN

; Determine the WAN connection service: "WANPPPConnection1" (DSL/PPPoE) or "WANIPConnection1" (cable, fiber, IP client)
; (cached per session as soon as the box has reported the connection type)
Func __CCFB_WANService()
	Local $sCached = __CCFB_CacheGet("wanservice")
	If Not @error Then Return $sCached
	Local $sDef = __CCFB_TR064_Get("Layer3Forwarding1", "GetDefaultConnectionService", "NewDefaultConnectionService")
	Local $bKnown = (@error = 0)
	Local $sSvc = "WANPPPConnection1"
	If $bKnown And StringInStr($sDef, "WANPPPConnection") And _CCFB_TR064_HasService("WANPPPConnection1") Then
		$sSvc = "WANPPPConnection1"
	ElseIf _CCFB_TR064_HasService("WANIPConnection1") Then
		$sSvc = "WANIPConnection1"
	EndIf
	If $bKnown Then __CCFB_CacheSet("wanservice", $sSvc)
	Return $sSvc
EndFunc   ;==>__CCFB_WANService

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetExternalIP
; Description ...: External IPv4 address of the box.
; ===============================================================================================================================
Func _CCFB_GetExternalIP()
	Local $sIP = __CCFB_TR064_Get(__CCFB_WANService(), "GetExternalIPAddress", "NewExternalIPAddress")
	Return SetError(@error, @extended, $sIP)
EndFunc   ;==>_CCFB_GetExternalIP

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetWANStatus
; Description ...: Connection status (GetStatusInfo): NewConnectionStatus ("Connected"...), NewUptime (s), NewLastConnectionError
; ===============================================================================================================================
Func _CCFB_GetWANStatus()
	Local $aRes = _CCFB_TR064_Call(__CCFB_WANService(), "GetStatusInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetWANStatus

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_IsInternetConnected
; Description ...: True if the internet connection is up (ConnectionStatus = "Connected").
; ===============================================================================================================================
Func _CCFB_IsInternetConnected()
	Local $aRes = _CCFB_GetWANStatus()
	If @error Then Return SetError(@error, @extended, False)
	Return (_CCFB_GetValue($aRes, "NewConnectionStatus") = "Connected")
EndFunc   ;==>_CCFB_IsInternetConnected

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Reconnect
; Description ...: Disconnects the internet connection (ForceTermination); the box reconnects automatically (new IP with DSL).
; Remarks .......: Replaces _FB_ReconnectInternet. Some boxes report error 501/707 despite a successful disconnect.
; ===============================================================================================================================
Func _CCFB_Reconnect()
	Local $sSvc = __CCFB_WANService()
	Local $iRet = __CCFB_TR064_Do($sSvc, "ForceTermination")
	If @error Then
		Local $iErr = @error, $iExt = @extended
		If $sSvc = "WANPPPConnection1" And _CCFB_TR064_HasService("WANIPConnection1") Then
			$iRet = __CCFB_TR064_Do("WANIPConnection1", "ForceTermination")
			If Not @error Then Return 1
		EndIf
		Return SetError($iErr, $iExt, 0)
	EndIf
	Return $iRet
EndFunc   ;==>_CCFB_Reconnect

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetLinkProperties
; Description ...: WANCommonInterfaceConfig:GetCommonLinkProperties - access type (DSL/Ethernet...), max. bit rates, link status.
; ===============================================================================================================================
Func _CCFB_GetLinkProperties()
	Local $aRes = _CCFB_TR064_Call("WANCommonInterfaceConfig1", "GetCommonLinkProperties")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetLinkProperties

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetTrafficInfo
; Description ...: WANCommonInterfaceConfig:X_AVM-DE_GetAddonInfos - current data rates, sent/received bytes (64 bit) etc.
; ===============================================================================================================================
Func _CCFB_GetTrafficInfo()
	Local $aRes = _CCFB_TR064_Call("WANCommonInterfaceConfig1", "X_AVM-DE_GetAddonInfos")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetTrafficInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetOnlineMonitor
; Description ...: Data of the online monitor (X_AVM-DE_GetOnlineMonitor) for a sync group (default 0).
; ===============================================================================================================================
Func _CCFB_GetOnlineMonitor($iSyncGroup = 0)
	Local $aRes = _CCFB_TR064_Call("WANCommonInterfaceConfig1", "X_AVM-DE_GetOnlineMonitor", __CCFB_Params("NewSyncGroupIndex", $iSyncGroup))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetOnlineMonitor

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetDSLInfo
; Description ...: DSL values (WANDSLInterfaceConfig:GetInfo): data rates, noise margin, attenuation ... (DSL boxes only)
; ===============================================================================================================================
Func _CCFB_GetDSLInfo()
	Local $aRes = _CCFB_TR064_Call("WANDSLInterfaceConfig1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetDSLInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_PortMapping_List
; Description ...: List of port forwardings (only those created via UPnP/TR-064 or reported by the WAN service).
; Return values .: 2D array, row 0 = column names: RemoteHost|ExternalPort|Protocol|InternalPort|InternalClient|Enabled|Description|LeaseDuration
; ===============================================================================================================================
Func _CCFB_PortMapping_List()
	Local $sSvc = __CCFB_WANService()
	Local $iCount = Int(__CCFB_TR064_Get($sSvc, "GetPortMappingNumberOfEntries", "NewPortMappingNumberOfEntries"))
	Local $iErr = @error
	Local $aOut[$iCount + 1][8] = [["RemoteHost", "ExternalPort", "Protocol", "InternalPort", "InternalClient", "Enabled", "Description", "LeaseDuration"]]
	If $iErr Then Return SetError($iErr, 0, $aOut)
	Local $aNames[8] = ["NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient", "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration"]
	For $i = 0 To $iCount - 1
		Local $aRes = _CCFB_TR064_Call($sSvc, "GetGenericPortMappingEntry", __CCFB_Params("NewPortMappingIndex", $i))
		If @error Then ContinueLoop
		For $j = 0 To 7
			$aOut[$i + 1][$j] = _CCFB_GetValue($aRes, $aNames[$j])
		Next
	Next
	Return $aOut
EndFunc   ;==>_CCFB_PortMapping_List

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_PortMapping_Add
; Description ...: Creates a port forwarding (AddPortMapping).
; Parameters ....: $iExternalPort, $sProtocol ("TCP"/"UDP"), $iInternalPort, $sInternalClient (IP in the LAN),
;                  $sDescription, $bEnabled (default True), $iLeaseDuration (0 = unlimited), $sRemoteHost ("" = all)
; Remarks .......: In the box, "Permit independent port sharing" must be active for the device, or the user must
;                  have settings rights.
; ===============================================================================================================================
Func _CCFB_PortMapping_Add($iExternalPort, $sProtocol, $iInternalPort, $sInternalClient, $sDescription = "", $bEnabled = True, $iLeaseDuration = 0, $sRemoteHost = "")
	Local $iRet = __CCFB_TR064_Do(__CCFB_WANService(), "AddPortMapping", __CCFB_Params("NewRemoteHost", $sRemoteHost, "NewExternalPort", $iExternalPort, _
			"NewProtocol", StringUpper($sProtocol), "NewInternalPort", $iInternalPort, "NewInternalClient", $sInternalClient, _
			"NewEnabled", __CCFB_Bool($bEnabled), "NewPortMappingDescription", $sDescription, "NewLeaseDuration", $iLeaseDuration))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_PortMapping_Add

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_PortMapping_Delete
; Description ...: Deletes a port forwarding (DeletePortMapping).
; ===============================================================================================================================
Func _CCFB_PortMapping_Delete($iExternalPort, $sProtocol, $sRemoteHost = "")
	Local $iRet = __CCFB_TR064_Do(__CCFB_WANService(), "DeletePortMapping", __CCFB_Params("NewRemoteHost", $sRemoteHost, "NewExternalPort", $iExternalPort, "NewProtocol", StringUpper($sProtocol)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_PortMapping_Delete

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetMyFritzInfo / _CCFB_GetRemoteAccessInfo / _CCFB_GetDDNSInfo
; Description ...: MyFRITZ! status, remote access (port, user, Let's Encrypt) and DynDNS settings.
; ===============================================================================================================================
Func _CCFB_GetMyFritzInfo()
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_MyFritz1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetMyFritzInfo

Func _CCFB_GetRemoteAccessInfo()
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_RemoteAccess1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetRemoteAccessInfo

Func _CCFB_GetDDNSInfo()
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_RemoteAccess1", "GetDDNSInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetDDNSInfo

#EndRegion TR-064 Internet / WAN

#Region TR-064 static routes (Layer3Forwarding)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Route_List
; Description ...: List of IPv4 routes (Layer3Forwarding:GetGenericForwardingEntry).
; Return values .: 2D array, row 0 = column names: Enable|Status|Type|DestIPAddress|DestSubnetMask|GatewayIPAddress|Interface|ForwardingMetric
; Remarks .......: Replaces the old HTML-based GetAllStaticRoutesIPV4/GetStaticRouteIPV4.
; ===============================================================================================================================
Func _CCFB_Route_List()
	Local $iCount = Int(__CCFB_TR064_Get("Layer3Forwarding1", "GetForwardNumberOfEntries", "NewForwardNumberOfEntries"))
	Local $iErr = @error, $iExt = @extended
	Local $aOut[1][8] = [["Enable", "Status", "Type", "DestIPAddress", "DestSubnetMask", "GatewayIPAddress", "Interface", "ForwardingMetric"]]
	If $iErr Then Return SetError($iErr, $iExt, $aOut)
	Local $aNames[8] = ["NewEnable", "NewStatus", "NewType", "NewDestIPAddress", "NewDestSubnetMask", "NewGatewayIPAddress", "NewInterface", "NewForwardingMetric"]
	For $i = 0 To $iCount - 1
		Local $aRes = _CCFB_TR064_Call("Layer3Forwarding1", "GetGenericForwardingEntry", __CCFB_Params("NewForwardingIndex", $i))
		If @error Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1][8]
		For $j = 0 To 7
			$aOut[UBound($aOut) - 1][$j] = _CCFB_GetValue($aRes, $aNames[$j])
		Next
	Next
	Return $aOut
EndFunc   ;==>_CCFB_Route_List

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Route_Add
; Description ...: Creates a static IPv4 route (Layer3Forwarding:AddForwardingEntry).
; Parameters ....: $sDest    - destination network or destination IP
;                  $sMask    - subnet mask (default 255.255.255.255 = host route)
;                  $sGateway - gateway in the LAN
;                  $iMetric  - metric (default 0)
;                  $bEnable  - enable the route (default True)
; ===============================================================================================================================
Func _CCFB_Route_Add($sDest, $sMask = "255.255.255.255", $sGateway = "", $iMetric = 0, $bEnable = True)
	Local $sIf = __CCFB_TR064_Get("Layer3Forwarding1", "GetDefaultConnectionService", "NewDefaultConnectionService")
	If @error Then $sIf = ""
	Local $sType = ($sMask = "255.255.255.255") ? "Host" : "Network"
	Local $iRet = __CCFB_TR064_Do("Layer3Forwarding1", "AddForwardingEntry", __CCFB_Params("NewType", $sType, "NewDestIPAddress", $sDest, _
			"NewDestSubnetMask", $sMask, "NewSourceIPAddress", "0.0.0.0", "NewSourceSubnetMask", "0.0.0.0", "NewGatewayIPAddress", $sGateway, _
			"NewInterface", $sIf, "NewForwardingMetric", $iMetric))
	If @error Then Return SetError(@error, @extended, 0)
	If Not $bEnable Then _CCFB_Route_SetEnable($sDest, $sMask, False)
	Return $iRet
EndFunc   ;==>_CCFB_Route_Add

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Route_Delete
; Description ...: Deletes a static IPv4 route (DeleteForwardingEntry).
; ===============================================================================================================================
Func _CCFB_Route_Delete($sDest, $sMask = "255.255.255.255")
	Local $iRet = __CCFB_TR064_Do("Layer3Forwarding1", "DeleteForwardingEntry", __CCFB_Params("NewDestIPAddress", $sDest, "NewDestSubnetMask", $sMask, _
			"NewSourceIPAddress", "0.0.0.0", "NewSourceSubnetMask", "0.0.0.0"))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Route_Delete

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Route_SetEnable
; Description ...: Enables/disables a static route.
; Remarks .......: Depending on the document, the AVM docs name the action "SetForwardingEntryEnable" or "...Enabled" - both are tried.
; ===============================================================================================================================
Func _CCFB_Route_SetEnable($sDest, $sMask, $bEnable)
	Local $aArgs = __CCFB_Params("NewDestIPAddress", $sDest, "NewDestSubnetMask", $sMask, "NewSourceIPAddress", "0.0.0.0", "NewSourceSubnetMask", "0.0.0.0", "NewEnable", __CCFB_Bool($bEnable))
	Local $iRet = __CCFB_TR064_Do("Layer3Forwarding1", "SetForwardingEntryEnable", $aArgs)
	If @error = $CCFB_ERR_TR064 And @extended = 401 Then $iRet = __CCFB_TR064_Do("Layer3Forwarding1", "SetForwardingEntryEnabled", $aArgs)
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Route_SetEnable

#EndRegion TR-064 static routes (Layer3Forwarding)

#Region TR-064 home network (hosts, WOL, parental control, LAN)

Global Const $__CCFB_HOSTFIELDS = "Index|IPAddress|MACAddress|Active|HostName|InterfaceType|X_AVM-DE_Port|X_AVM-DE_Speed|X_AVM-DE_Guest|X_AVM-DE_VPN|X_AVM-DE_WANAccess|X_AVM-DE_Disallow|X_AVM-DE_FriendlyName|X_AVM-DE_Model|X_AVM-DE_DeviceClass|X_AVM-DE_FilterProfileID"

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_GetList
; Description ...: List of all home network devices (one request via X_AVM-DE_GetHostListPath, otherwise one query per index).
; Parameters ....: $bOnlyActive - True = only active (connected) devices
; Return values .: 2D array, row 0 = column names (see $__CCFB_HOSTFIELDS), devices from row 1
; ===============================================================================================================================
Func _CCFB_Hosts_GetList($bOnlyActive = False)
	Local $aOut
	Local $sPath = __CCFB_TR064_Get("Hosts1", "X_AVM-DE_GetHostListPath", "NewX_AVM-DE_HostListPath")
	If Not @error And $sPath <> "" Then
		Local $sXml = _CCFB_TR064_GetUrl($sPath)
		If Not @error Then $aOut = __CCFB_XmlListToArray($sXml, "Item", $__CCFB_HOSTFIELDS)
	EndIf
	If Not IsArray($aOut) Then
		; Fallback: GetGenericHostEntry per index (slower, fewer fields)
		Local $iCount = Int(__CCFB_TR064_Get("Hosts1", "GetHostNumberOfEntries", "NewHostNumberOfEntries"))
		If @error Then Return SetError(@error, @extended, "")
		Local $aF = StringSplit($__CCFB_HOSTFIELDS, "|", $STR_NOCOUNT)
		Local $aTmp[$iCount + 1][UBound($aF)]
		For $j = 0 To UBound($aF) - 1
			$aTmp[0][$j] = $aF[$j]
		Next
		For $i = 0 To $iCount - 1
			Local $aRes = _CCFB_TR064_Call("Hosts1", "GetGenericHostEntry", __CCFB_Params("NewIndex", $i))
			If @error Then ContinueLoop
			$aTmp[$i + 1][0] = $i
			For $j = 1 To UBound($aF) - 1
				$aTmp[$i + 1][$j] = _CCFB_GetValue($aRes, "New" & $aF[$j])
			Next
		Next
		$aOut = $aTmp
	EndIf
	If $bOnlyActive Then
		Local $aAct[1][UBound($aOut, 2)], $iN = 1
		For $j = 0 To UBound($aOut, 2) - 1
			$aAct[0][$j] = $aOut[0][$j]
		Next
		For $i = 1 To UBound($aOut) - 1
			If $aOut[$i][3] = "1" Then
				ReDim $aAct[$iN + 1][UBound($aOut, 2)]
				For $j = 0 To UBound($aOut, 2) - 1
					$aAct[$iN][$j] = $aOut[$i][$j]
				Next
				$iN += 1
			EndIf
		Next
		Return $aAct
	EndIf
	Return $aOut
EndFunc   ;==>_CCFB_Hosts_GetList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_GetByMAC / _CCFB_Hosts_GetByIP
; Description ...: Single home network device by MAC (GetSpecificHostEntry) or IP (X_AVM-DE_GetSpecificHostEntryByIP).
; Return values .: 2D array [Name][Value]
; ===============================================================================================================================
Func _CCFB_Hosts_GetByMAC($sMAC)
	Local $aRes = _CCFB_TR064_Call("Hosts1", "GetSpecificHostEntry", __CCFB_Params("NewMACAddress", __CCFB_NormMAC($sMAC)))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_Hosts_GetByMAC

Func _CCFB_Hosts_GetByIP($sIP)
	Local $aRes = _CCFB_TR064_Call("Hosts1", "X_AVM-DE_GetSpecificHostEntryByIP", __CCFB_Params("NewIPAddress", $sIP))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_Hosts_GetByIP

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WakeOnLAN
; Description ...: Wakes a home network device via Wake on LAN through the box (Hosts:X_AVM-DE_WakeOnLANByMACAddress).
; Parameters ....: $sMAC - MAC address (separator ":" or "-" or none)
; ===============================================================================================================================
Func _CCFB_WakeOnLAN($sMAC)
	Local $iRet = __CCFB_TR064_Do("Hosts1", "X_AVM-DE_WakeOnLANByMACAddress", __CCFB_Params("NewMACAddress", __CCFB_NormMAC($sMAC)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_WakeOnLAN

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_SetName
; Description ...: Changes the device name of a home network device (X_AVM-DE_SetHostNameByMACAddress).
; ===============================================================================================================================
Func _CCFB_Hosts_SetName($sMAC, $sName)
	Local $iRet = __CCFB_TR064_Do("Hosts1", "X_AVM-DE_SetHostNameByMACAddress", __CCFB_Params("NewMACAddress", __CCFB_NormMAC($sMAC), "NewHostName", $sName))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Hosts_SetName

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_GetMeshTopology
; Description ...: Mesh topology as JSON text (X_AVM-DE_GetMeshListPath). Parse e.g. with a JSON UDF.
; ===============================================================================================================================
Func _CCFB_Hosts_GetMeshTopology()
	Local $sPath = __CCFB_TR064_Get("Hosts1", "X_AVM-DE_GetMeshListPath", "NewX_AVM-DE_MeshListPath")
	If @error Then Return SetError(@error, @extended, "")
	Local $sJson = _CCFB_TR064_GetUrl($sPath)
	Return SetError(@error, @extended, $sJson)
EndFunc   ;==>_CCFB_Hosts_GetMeshTopology

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_SetInternetAccess
; Description ...: Blocks or allows internet access of a device (parental control, X_AVM-DE_HostFilter:DisallowWANAccessByIP).
; Parameters ....: $sIP - IPv4 address of the device, $bAllow - True = allow, False = block
; ===============================================================================================================================
Func _CCFB_Hosts_SetInternetAccess($sIP, $bAllow)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_HostFilter1", "DisallowWANAccessByIP", __CCFB_Params("NewIPv4Address", $sIP, "NewDisallow", ($bAllow ? 0 : 1)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Hosts_SetInternetAccess

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Hosts_GetInternetAccess
; Description ...: Query internet access of a device (GetWANAccessByIP): NewWANAccess ("granted"/"denied"/"error"), NewDisallow
; ===============================================================================================================================
Func _CCFB_Hosts_GetInternetAccess($sIP)
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_HostFilter1", "GetWANAccessByIP", __CCFB_Params("NewIPv4Address", $sIP))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_Hosts_GetInternetAccess

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetLANInfo
; Description ...: LAN/DHCP settings (LANHostConfigManagement:GetInfo): DHCP range, subnet mask, DNS, domain ...
; ===============================================================================================================================
Func _CCFB_GetLANInfo()
	Local $aRes = _CCFB_TR064_Call("LANHostConfigManagement1", "GetInfo")
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GetLANInfo

; Bring a MAC address into the form AA:BB:CC:DD:EE:FF
Func __CCFB_NormMAC($sMAC)
	Local $sHex = StringUpper(StringRegExpReplace($sMAC, "[^0-9A-Fa-f]", ""))
	If StringLen($sHex) <> 12 Then Return $sMAC
	Return StringRegExpReplace($sHex, "(..)(?!$)", "$1:")
EndFunc   ;==>__CCFB_NormMAC

#EndRegion TR-064 home network (hosts, WOL, parental control, LAN)

#Region TR-064 WLAN

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetCount
; Description ...: Number of WLANConfiguration services (typically 3: 2.4 GHz, 5 GHz, guest; 4 with tri-band).
; ===============================================================================================================================
Func _CCFB_WLAN_GetCount()
	Local $iN = 0
	While _CCFB_TR064_HasService("WLANConfiguration" & ($iN + 1))
		$iN += 1
	WEnd
	Return $iN
EndFunc   ;==>_CCFB_WLAN_GetCount

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetGuestIndex
; Description ...: Determines the number of the guest WLAN service (X_AVM-DE_APType = "guest"), otherwise the highest service.
; Return values .: Number n for "WLANConfiguration<n>", 0 = no WLAN
; Remarks .......: Cached per session (see _CCFB_ClearCache).
; ===============================================================================================================================
Func _CCFB_WLAN_GetGuestIndex()
	Local $vCached = __CCFB_CacheGet("guestwlan")
	If Not @error Then Return $vCached
	Local $iCount = _CCFB_WLAN_GetCount(), $bAnswered = False
	For $i = $iCount To 1 Step -1
		Local $sType = __CCFB_TR064_Get("WLANConfiguration" & $i, "X_AVM-DE_GetWLANExtInfo", "NewX_AVM-DE_APType")
		If @error Then ContinueLoop
		$bAnswered = True
		If StringLower($sType) = "guest" Then Return __CCFB_CacheSet("guestwlan", $i)
	Next
	; only remember if the box has answered (otherwise e.g. a login error would be stored permanently)
	If $bAnswered Then __CCFB_CacheSet("guestwlan", $iCount)
	Return $iCount
EndFunc   ;==>_CCFB_WLAN_GetGuestIndex

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetInfo
; Description ...: GetInfo + X_AVM-DE_GetWLANExtInfo of a WLAN service (NewEnable, NewStatus, NewSSID, NewChannel,
;                  NewBeaconType, NewX_AVM-DE_FrequencyBand, NewX_AVM-DE_APType, NewX_AVM-DE_TimeRemain ...).
; Parameters ....: $iWLAN - 1 = 2.4 GHz, 2 = 5 GHz, 3 = guest (depends on model; see _CCFB_WLAN_GetGuestIndex)
; ===============================================================================================================================
Func _CCFB_WLAN_GetInfo($iWLAN = 1)
	Local $aRes = _CCFB_TR064_Call("WLANConfiguration" & $iWLAN, "GetInfo")
	If @error Then Return SetError(@error, @extended, $aRes)
	Local $aExt = _CCFB_TR064_Call("WLANConfiguration" & $iWLAN, "X_AVM-DE_GetWLANExtInfo")
	If Not @error And UBound($aExt) > 0 Then
		Local $iBase = UBound($aRes)
		ReDim $aRes[$iBase + UBound($aExt)][2]
		For $i = 0 To UBound($aExt) - 1
			$aRes[$iBase + $i][0] = $aExt[$i][0]
			$aRes[$iBase + $i][1] = $aExt[$i][1]
		Next
	EndIf
	Return $aRes
EndFunc   ;==>_CCFB_WLAN_GetInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetEnable / _CCFB_WLAN_SetEnable
; Description ...: Query or switch on/off the radio network of a WLAN service.
; ===============================================================================================================================
Func _CCFB_WLAN_GetEnable($iWLAN = 1)
	Local $s = __CCFB_TR064_Get("WLANConfiguration" & $iWLAN, "GetInfo", "NewEnable")
	If @error Then Return SetError(@error, @extended, -1)
	Return Int($s)
EndFunc   ;==>_CCFB_WLAN_GetEnable

Func _CCFB_WLAN_SetEnable($iWLAN, $bEnable)
	Local $iRet = __CCFB_TR064_Do("WLANConfiguration" & $iWLAN, "SetEnable", __CCFB_Params("NewEnable", __CCFB_Bool($bEnable)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_WLAN_SetEnable

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_SetAll
; Description ...: Switches the complete WLAN on/off (X_AVM-DE_SetWLANGlobalEnable). Replaces _FB_SetWLANbyDial.
; ===============================================================================================================================
Func _CCFB_WLAN_SetAll($bEnable)
	Local $iRet = __CCFB_TR064_Do("WLANConfiguration1", "X_AVM-DE_SetWLANGlobalEnable", __CCFB_Params("NewX_AVM-DE_WLANGlobalEnable", __CCFB_Bool($bEnable)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_WLAN_SetAll

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_SetSSID
; Description ...: Changes the name (SSID) of a radio network.
; ===============================================================================================================================
Func _CCFB_WLAN_SetSSID($iWLAN, $sSSID)
	Local $iRet = __CCFB_TR064_Do("WLANConfiguration" & $iWLAN, "SetSSID", __CCFB_Params("NewSSID", $sSSID))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_WLAN_SetSSID

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetPassword / _CCFB_WLAN_SetPassword
; Description ...: Read or set the WLAN network key (WPA passphrase) (GetSecurityKeys/SetSecurityKeys).
; Remarks .......: According to AVM, GetSecurityKeys/SetSecurityKeys (guest network) require the right "restricted settings for apps".
; ===============================================================================================================================
Func _CCFB_WLAN_GetPassword($iWLAN = 1)
	Local $s = __CCFB_TR064_Get("WLANConfiguration" & $iWLAN, "GetSecurityKeys", "NewKeyPassphrase")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_WLAN_GetPassword

Func _CCFB_WLAN_SetPassword($iWLAN, $sPassphrase)
	If StringLen($sPassphrase) < 8 Or StringLen($sPassphrase) > 63 Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "WLAN key must be 8 to 63 characters long", 0))
	Local $iRet = __CCFB_TR064_Do("WLANConfiguration" & $iWLAN, "SetSecurityKeys", __CCFB_Params("NewWEPKey0", "", "NewWEPKey1", "", _
			"NewWEPKey2", "", "NewWEPKey3", "", "NewPreSharedKey", "", "NewKeyPassphrase", $sPassphrase))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_WLAN_SetPassword

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WLAN_GetClients
; Description ...: Devices connected to a radio network.
; Return values .: 2D array, row 0 = column names: MACAddress|IPAddress|AuthState|Speed|SignalStrength|ChannelWidth
; ===============================================================================================================================
Func _CCFB_WLAN_GetClients($iWLAN = 1)
	Local $sSvc = "WLANConfiguration" & $iWLAN
	Local $iCount = Int(__CCFB_TR064_Get($sSvc, "GetTotalAssociations", "NewTotalAssociations"))
	Local $iErr = @error, $iExt = @extended
	Local $aOut[1][6] = [["MACAddress", "IPAddress", "AuthState", "Speed", "SignalStrength", "ChannelWidth"]]
	If $iErr Then Return SetError($iErr, $iExt, $aOut)
	Local $aNames[6] = ["NewAssociatedDeviceMACAddress", "NewAssociatedDeviceIPAddress", "NewAssociatedDeviceAuthState", "NewX_AVM-DE_Speed", "NewX_AVM-DE_SignalStrength", "NewX_AVM-DE_ChannelWidth"]
	For $i = 0 To $iCount - 1
		Local $aRes = _CCFB_TR064_Call($sSvc, "GetGenericAssociatedDeviceInfo", __CCFB_Params("NewAssociatedDeviceIndex", $i))
		If @error Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1][6]
		For $j = 0 To 5
			$aOut[UBound($aOut) - 1][$j] = _CCFB_GetValue($aRes, $aNames[$j])
		Next
	Next
	Return $aOut
EndFunc   ;==>_CCFB_WLAN_GetClients

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GuestWLAN_GetInfo / _CCFB_GuestWLAN_SetEnable / _CCFB_GuestWLAN_SetPassword
; Description ...: Convenience functions for the WLAN guest access (the correct WLAN service is determined automatically).
; ===============================================================================================================================
Func _CCFB_GuestWLAN_GetInfo()
	Local $i = _CCFB_WLAN_GetGuestIndex()
	If $i = 0 Then Return SetError($CCFB_ERR_NOSERVICE, 0, __CCFB_Err($CCFB_ERR_NOSERVICE, 0, "No WLAN service available", ""))
	Local $aRes = _CCFB_WLAN_GetInfo($i)
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_GuestWLAN_GetInfo

Func _CCFB_GuestWLAN_SetEnable($bEnable)
	Local $i = _CCFB_WLAN_GetGuestIndex()
	If $i = 0 Then Return SetError($CCFB_ERR_NOSERVICE, 0, __CCFB_Err($CCFB_ERR_NOSERVICE, 0, "No WLAN service available", 0))
	Local $iRet = _CCFB_WLAN_SetEnable($i, $bEnable)
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_GuestWLAN_SetEnable

Func _CCFB_GuestWLAN_SetPassword($sPassphrase)
	Local $i = _CCFB_WLAN_GetGuestIndex()
	If $i = 0 Then Return SetError($CCFB_ERR_NOSERVICE, 0, __CCFB_Err($CCFB_ERR_NOSERVICE, 0, "No WLAN service available", 0))
	Local $iRet = _CCFB_WLAN_SetPassword($i, $sPassphrase)
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_GuestWLAN_SetPassword

#EndRegion TR-064 WLAN

#Region TR-064 telephony

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Dial
; Description ...: Click to dial: rings a phone and dials the number after pick-up (X_VoIP:X_AVM-DE_DialNumber).
; Parameters ....: $sNumber    - phone number or internal code (e.g. "**9", "#96*5*")
;                  $sPhoneName - optional: phone, e.g. "FON1: Telefon" or "DECT: Mobilteil 1" (see _CCFB_GetPhonePorts).
;                                Empty = the click-to-dial phone configured in the box
; Remarks .......: "Telephony > Calls > Use dialing aid" must be enabled in the box and the user needs telephony rights.
; ===============================================================================================================================
Func _CCFB_Dial($sNumber, $sPhoneName = "")
	If $sPhoneName <> "" Then
		_CCFB_DialSetPhone($sPhoneName)
		If @error Then Return SetError(@error, @extended, 0)
	EndIf
	Local $iRet = __CCFB_TR064_Do("X_VoIP1", "X_AVM-DE_DialNumber", __CCFB_Params("NewX_AVM-DE_PhoneNumber", $sNumber))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Dial

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_DialHangup
; Description ...: Cancels a dialing process started via click to dial (X_AVM-DE_DialHangup).
; ===============================================================================================================================
Func _CCFB_DialHangup()
	Local $iRet = __CCFB_TR064_Do("X_VoIP1", "X_AVM-DE_DialHangup")
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_DialHangup

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_DialGetPhone / _CCFB_DialSetPhone
; Description ...: Read or set the click-to-dial phone (X_AVM-DE_DialGetConfig / X_AVM-DE_DialSetConfig).
; ===============================================================================================================================
Func _CCFB_DialGetPhone()
	Local $s = __CCFB_TR064_Get("X_VoIP1", "X_AVM-DE_DialGetConfig", "NewX_AVM-DE_PhoneName")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_DialGetPhone

Func _CCFB_DialSetPhone($sPhoneName)
	Local $iRet = __CCFB_TR064_Do("X_VoIP1", "X_AVM-DE_DialSetConfig", __CCFB_Params("NewX_AVM-DE_PhoneName", $sPhoneName))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_DialSetPhone

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetPhonePorts
; Description ...: Names of the phones usable for click to dial (X_AVM-DE_GetPhonePort with index 1..n).
; Return values .: 1D array with names like "FON1: Telefon", "DECT: Mobilteil 1", "ISDN: Alle" (as shown by the box)
; Remarks .......: Cached per session (see _CCFB_ClearCache).
; ===============================================================================================================================
Func _CCFB_GetPhonePorts()
	Local $aCached = __CCFB_CacheGet("phoneports")
	If Not @error Then Return $aCached
	Local $aOut[0], $iErr, $iExt
	$__g_bCCFB_ListScan = True
	For $i = 1 To 50
		Local $s = __CCFB_TR064_Get("X_VoIP1", "X_AVM-DE_GetPhonePort", "NewX_AVM-DE_PhoneName", __CCFB_Params("NewIndex", $i))
		$iErr = @error
		$iExt = @extended
		If $iErr Then ExitLoop
		If $s = "" Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1]
		$aOut[UBound($aOut) - 1] = $s
	Next
	$__g_bCCFB_ListScan = False
	; real errors (connection, login, rights) are passed on, only the end of the list is not an error
	If $iErr And Not __CCFB_IsListEnd($iErr, $iExt) Then Return SetError($iErr, $iExt, $aOut)
	$__g_sCCFB_LastError = ""
	If UBound($aOut) > 0 Then __CCFB_CacheSet("phoneports", $aOut)
	Return $aOut
EndFunc   ;==>_CCFB_GetPhonePorts

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetNumbers
; Description ...: Configured own phone numbers (X_VoIP:X_AVM-DE_GetNumbers). Replaces _FB_GetMSNs.
; Return values .: 2D array, row 0 = column names: Number|Type|Index|Name (Type e.g. eVoIP, eISDN, ePOTS, eGSM)
; ===============================================================================================================================
Func _CCFB_GetNumbers()
	Local $sXml = __CCFB_TR064_Get("X_VoIP1", "X_AVM-DE_GetNumbers", "NewNumberList")
	If @error Then
		Local $aE[1][4] = [["Number", "Type", "Index", "Name"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Return __CCFB_XmlListToArray($sXml, "Item", "Number|Type|Index|Name")
EndFunc   ;==>_CCFB_GetNumbers

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_GetVoIPAccounts
; Description ...: List of internet telephony accounts (X_AVM-DE_GetVoIPAccounts) as XML text.
; ===============================================================================================================================
Func _CCFB_GetVoIPAccounts()
	Local $s = __CCFB_TR064_Get("X_VoIP1", "X_AVM-DE_GetVoIPAccounts", "NewX_AVM-DE_VoIPAccountList")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_GetVoIPAccounts

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallList_Get
; Description ...: Call list as raw text (X_AVM-DE_OnTel:GetCallList).
; Parameters ....: $iDays - only the last n days (0 = all), $iMax - at most n entries (0 = all),
;                  $bCSV - True = CSV instead of XML
; ===============================================================================================================================
Func _CCFB_CallList_Get($iDays = 0, $iMax = 0, $bCSV = False)
	Local $sUrl = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetCallList", "NewCallListURL")
	If @error Then Return SetError(@error, @extended, "")
	If $sUrl = "" Then Return SetError($CCFB_ERR_FAILED, 0, __CCFB_Err($CCFB_ERR_FAILED, 0, "Call list is disabled in the box", ""))
	Local $sAdd = ""
	If $iDays > 0 Then $sAdd &= "&days=" & Int($iDays)
	If $iMax > 0 Then $sAdd &= "&max=" & Int($iMax)
	If $bCSV Then $sAdd &= "&type=csv"
	Local $sText = _CCFB_TR064_GetUrl($sUrl, StringTrimLeft($sAdd, 1))
	Return SetError(@error, @extended, $sText)
EndFunc   ;==>_CCFB_CallList_Get

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallList_GetArray
; Description ...: Call list as 2D array.
; Return values .: Row 0 = column names: Id|Type|Caller|Called|CallerNumber|CalledNumber|Name|Numbertype|Device|Port|Date|Duration|Count|Path
;                  Type: 1 = incoming, 2 = missed, 3 = outgoing, 9 = active incoming, 10 = rejected, 11 = active outgoing
; ===============================================================================================================================
Func _CCFB_CallList_GetArray($iDays = 0, $iMax = 0)
	Local $sXml = _CCFB_CallList_Get($iDays, $iMax)
	If @error Then
		Local $aE[1][14] = [["Id", "Type", "Caller", "Called", "CallerNumber", "CalledNumber", "Name", "Numbertype", "Device", "Port", "Date", "Duration", "Count", "Path"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Return __CCFB_XmlListToArray($sXml, "Call", "Id|Type|Caller|Called|CallerNumber|CalledNumber|Name|Numbertype|Device|Port|Date|Duration|Count|Path")
EndFunc   ;==>_CCFB_CallList_GetArray

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Phonebook_List
; Description ...: IDs of the phonebooks (GetPhonebookList) and their names.
; Return values .: 2D-Array [ID][Name]
; ===============================================================================================================================
Func _CCFB_Phonebook_List()
	Local $aOut[0][2]
	Local $sList = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetPhonebookList", "NewPhonebookList")
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $aIDs = StringSplit(StringStripWS($sList, 8), ",", $STR_NOCOUNT)
	For $i = 0 To UBound($aIDs) - 1
		If $aIDs[$i] = "" Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1][2]
		$aOut[UBound($aOut) - 1][0] = $aIDs[$i]
		$aOut[UBound($aOut) - 1][1] = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetPhonebook", "NewPhonebookName", __CCFB_Params("NewPhonebookID", $aIDs[$i]))
	Next
	Return $aOut
EndFunc   ;==>_CCFB_Phonebook_List

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Phonebook_Download
; Description ...: Loads a phonebook as XML (GetPhonebook URL). Optionally directly into a file.
; Parameters ....: $iID - phonebook ID (0 = main phonebook), $sSaveAs - file path or "" (return only)
; ===============================================================================================================================
Func _CCFB_Phonebook_Download($iID = 0, $sSaveAs = "")
	Local $sUrl = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetPhonebook", "NewPhonebookURL", __CCFB_Params("NewPhonebookID", $iID))
	If @error Then Return SetError(@error, @extended, "")
	Local $sXml = _CCFB_TR064_GetUrl($sUrl)
	If @error Then Return SetError(@error, @extended, "")
	If Not StringInStr($sXml, "<phonebook") Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "Response is not a phonebook", ""))
	If $sSaveAs <> "" Then
		Local $hFile = FileOpen($sSaveAs, $FO_OVERWRITE + $FO_UTF8_NOBOM + $FO_CREATEPATH)
		If $hFile = -1 Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "File not writable: " & $sSaveAs, $sXml))
		FileWrite($hFile, $sXml)
		FileClose($hFile)
	EndIf
	Return $sXml
EndFunc   ;==>_CCFB_Phonebook_Download

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Phonebook_GetEntries
; Description ...: Entries of a phonebook, one row per phone number.
; Return values .: 2D array, row 0 = column names: UniqueID|Name|Number|NumberType|Quickdial|Vanity|Prio
; ===============================================================================================================================
Func _CCFB_Phonebook_GetEntries($iID = 0)
	Local $aOut[1][7] = [["UniqueID", "Name", "Number", "NumberType", "Quickdial", "Vanity", "Prio"]]
	Local $sXml = _CCFB_Phonebook_Download($iID)
	If @error Then Return SetError(@error, @extended, $aOut)
	Return __CCFB_ParseContacts($sXml)
EndFunc   ;==>_CCFB_Phonebook_GetEntries

; Phonebook XML to table (one row per phone number)
Func __CCFB_ParseContacts($sXml)
	Local $aOut[1][7] = [["UniqueID", "Name", "Number", "NumberType", "Quickdial", "Vanity", "Prio"]]
	Local $aContacts = __CCFB_XmlBlocks($sXml, "contact")
	For $i = 0 To UBound($aContacts) - 1
		Local $sName = __CCFB_XmlGet($aContacts[$i], "realName")
		Local $sUID = __CCFB_XmlGet($aContacts[$i], "uniqueid")
		Local $aNums = __CCFB_XmlBlocks($aContacts[$i], "number")
		If UBound($aNums) = 0 Then
			ReDim $aOut[UBound($aOut) + 1][7]
			$aOut[UBound($aOut) - 1][0] = $sUID
			$aOut[UBound($aOut) - 1][1] = $sName
			ContinueLoop
		EndIf
		For $j = 0 To UBound($aNums) - 1
			Local $sOpen = StringRegExpReplace($aNums[$j], "(?s)^(<[^>]*>).*$", "$1")
			ReDim $aOut[UBound($aOut) + 1][7]
			$aOut[UBound($aOut) - 1][0] = $sUID
			$aOut[UBound($aOut) - 1][1] = $sName
			$aOut[UBound($aOut) - 1][2] = __CCFB_XmlGet($aNums[$j], "number")
			$aOut[UBound($aOut) - 1][3] = __CCFB_XmlAttr($sOpen, "type")
			$aOut[UBound($aOut) - 1][4] = __CCFB_XmlAttr($sOpen, "quickdial")
			$aOut[UBound($aOut) - 1][5] = __CCFB_XmlAttr($sOpen, "vanity")
			$aOut[UBound($aOut) - 1][6] = __CCFB_XmlAttr($sOpen, "prio")
		Next
	Next
	Return $aOut
EndFunc   ;==>__CCFB_ParseContacts

; Contact XML for SetPhonebookEntryUID/SetCallBarringEntry
Func __CCFB_ContactXml($sName, $sNumber, $sType = "home", $sUniqueID = "")
	Return '<?xml version="1.0" encoding="utf-8"?><contact><category>0</category><person><realName>' & __CCFB_XmlEscape($sName) & _
			'</realName></person><telephony><number type="' & __CCFB_XmlEscape($sType) & '" prio="1" id="0">' & __CCFB_XmlEscape($sNumber) & _
			'</number></telephony>' & ($sUniqueID <> "" ? "<uniqueid>" & __CCFB_XmlEscape($sUniqueID) & "</uniqueid>" : "") & "</contact>"
EndFunc   ;==>__CCFB_ContactXml

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Phonebook_AddEntry
; Description ...: Adds a contact with one phone number or changes it ($sUniqueID given).
; Parameters ....: $iID - phonebook ID, $sName, $sNumber, $sType ("home", "mobile", "work", "fax_work"), $sUniqueID
; Return values .: UniqueID of the entry, on failure "" and @error
; ===============================================================================================================================
Func _CCFB_Phonebook_AddEntry($iID, $sName, $sNumber, $sType = "home", $sUniqueID = "")
	Local $s = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "SetPhonebookEntryUID", "NewPhonebookEntryUniqueID", _
			__CCFB_Params("NewPhonebookID", $iID, "NewPhonebookEntryData", __CCFB_ContactXml($sName, $sNumber, $sType, $sUniqueID)))
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_Phonebook_AddEntry

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Phonebook_DeleteEntry
; Description ...: Deletes a contact by its UniqueID (DeletePhonebookEntryUID).
; ===============================================================================================================================
Func _CCFB_Phonebook_DeleteEntry($iID, $sUniqueID)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_OnTel1", "DeletePhonebookEntryUID", __CCFB_Params("NewPhonebookID", $iID, "NewPhonebookEntryUniqueID", $sUniqueID))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Phonebook_DeleteEntry

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallBarring_GetList
; Description ...: Call barrings (block list for incoming calls, GetCallBarringList). Replaces _FB_GetBlacklist for "in".
; Return values .: 2D array, row 0 = column names: UniqueID|Name|Number|NumberType|Quickdial|Vanity|Prio
; ===============================================================================================================================
Func _CCFB_CallBarring_GetList()
	Local $aOut[1][7] = [["UniqueID", "Name", "Number", "NumberType", "Quickdial", "Vanity", "Prio"]]
	Local $sUrl = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetCallBarringList", "NewPhonebookURL")
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $sXml = _CCFB_TR064_GetUrl($sUrl)
	If @error Then Return SetError(@error, @extended, $aOut)
	Return __CCFB_ParseContacts($sXml)
EndFunc   ;==>_CCFB_CallBarring_GetList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallBarring_Add
; Description ...: Blocks a phone number for incoming calls (SetCallBarringEntry). Returns the UniqueID.
; ===============================================================================================================================
Func _CCFB_CallBarring_Add($sNumber, $sName = "")
	If $sName = "" Then $sName = $sNumber
	Local $s = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "SetCallBarringEntry", "NewPhonebookEntryUniqueID", _
			__CCFB_Params("NewPhonebookEntryData", __CCFB_ContactXml($sName, $sNumber, "home")))
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_CallBarring_Add

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallBarring_Delete
; Description ...: Removes a call barring by its UniqueID (DeleteCallBarringEntryUID).
; ===============================================================================================================================
Func _CCFB_CallBarring_Delete($sUniqueID)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_OnTel1", "DeleteCallBarringEntryUID", __CCFB_Params("NewPhonebookEntryUniqueID", $sUniqueID))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_CallBarring_Delete

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallBarring_DeleteNumber
; Description ...: Removes all call barrings for a phone number. Returns the number of removed entries (0 + @error if none).
; ===============================================================================================================================
Func _CCFB_CallBarring_DeleteNumber($sNumber)
	Local $aList = _CCFB_CallBarring_GetList()
	If @error Then Return SetError(@error, @extended, 0)
	Local $iCount = 0
	For $i = 1 To UBound($aList) - 1
		If $aList[$i][2] = $sNumber And $aList[$i][0] <> "" Then
			If _CCFB_CallBarring_Delete($aList[$i][0]) Then $iCount += 1
		EndIf
	Next
	If $iCount = 0 Then Return SetError($CCFB_ERR_NOTFOUND, 0, __CCFB_Err($CCFB_ERR_NOTFOUND, 0, "Phone number " & $sNumber & " is not blocked", 0))
	Return $iCount
EndFunc   ;==>_CCFB_CallBarring_DeleteNumber

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Deflection_List
; Description ...: Call deflections (GetDeflections).
; Return values .: 2D array, row 0 = column names: DeflectionId|Enable|Type|Number|DeflectionToNumber|Mode|Outgoing|PhonebookID
; ===============================================================================================================================
Func _CCFB_Deflection_List()
	Local $sXml = __CCFB_TR064_Get("X_AVM-DE_OnTel1", "GetDeflections", "NewDeflectionList")
	If @error Then
		Local $aE[1][8] = [["DeflectionId", "Enable", "Type", "Number", "DeflectionToNumber", "Mode", "Outgoing", "PhonebookID"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Return __CCFB_XmlListToArray($sXml, "Item", "DeflectionId|Enable|Type|Number|DeflectionToNumber|Mode|Outgoing|PhonebookID")
EndFunc   ;==>_CCFB_Deflection_List

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Deflection_SetEnable
; Description ...: Switch a call deflection on/off (SetDeflectionEnable).
; ===============================================================================================================================
Func _CCFB_Deflection_SetEnable($iDeflectionID, $bEnable)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_OnTel1", "SetDeflectionEnable", __CCFB_Params("NewDeflectionId", $iDeflectionID, "NewEnable", __CCFB_Bool($bEnable)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_Deflection_SetEnable

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AlarmClock_List / _CCFB_AlarmClock_SetEnable
; Description ...: Read alarm clocks (row 0 = column names: Index|Enable|Name|Time|Weekdays|PhoneName) or switch them on/off.
; ===============================================================================================================================
Func _CCFB_AlarmClock_List()
	Local $aOut[1][6] = [["Index", "Enable", "Name", "Time", "Weekdays", "PhoneName"]]
	Local $iCount = Int(__CCFB_TR064_Get("X_VoIP1", "X_AVM-DE_GetNumberOfAlarmClocks", "NewX_AVM-DE_NumberOfAlarmClocks"))
	If @error Then Return SetError(@error, @extended, $aOut)
	For $i = 0 To $iCount - 1
		Local $aRes = _CCFB_TR064_Call("X_VoIP1", "X_AVM-DE_GetAlarmClock", __CCFB_Params("NewIndex", $i))
		If @error Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1][6]
		$aOut[UBound($aOut) - 1][0] = $i
		$aOut[UBound($aOut) - 1][1] = _CCFB_GetValue($aRes, "NewX_AVM-DE_AlarmClockEnable")
		$aOut[UBound($aOut) - 1][2] = _CCFB_GetValue($aRes, "NewX_AVM-DE_AlarmClockName")
		$aOut[UBound($aOut) - 1][3] = _CCFB_GetValue($aRes, "NewX_AVM-DE_AlarmClockTime")
		$aOut[UBound($aOut) - 1][4] = _CCFB_GetValue($aRes, "NewX_AVM-DE_AlarmClockWeekdays")
		$aOut[UBound($aOut) - 1][5] = _CCFB_GetValue($aRes, "NewX_AVM-DE_AlarmClockPhoneName")
	Next
	Return $aOut
EndFunc   ;==>_CCFB_AlarmClock_List

Func _CCFB_AlarmClock_SetEnable($iIndex, $bEnable)
	Local $iRet = __CCFB_TR064_Do("X_VoIP1", "X_AVM-DE_SetAlarmClockEnable", __CCFB_Params("NewIndex", $iIndex, "NewX_AVM-DE_AlarmClockEnable", __CCFB_Bool($bEnable)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_AlarmClock_SetEnable

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_DECT_GetHandsets
; Description ...: Registered DECT devices (X_AVM-DE_Dect).
; Return values .: 2D array, row 0 = column names: ID|Active|Name|Model|UpdateAvailable|UpdateSuccessful|UpdateInfo
; ===============================================================================================================================
Func _CCFB_DECT_GetHandsets()
	Local $aOut[1][7] = [["ID", "Active", "Name", "Model", "UpdateAvailable", "UpdateSuccessful", "UpdateInfo"]]
	Local $iCount = Int(__CCFB_TR064_Get("X_AVM-DE_Dect1", "GetNumberOfDectEntries", "NewNumberOfEntries"))
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $aNames[7] = ["NewID", "NewActive", "NewName", "NewModel", "NewUpdateAvailable", "NewUpdateSuccessful", "NewUpdateInfo"]
	For $i = 0 To $iCount - 1
		Local $aRes = _CCFB_TR064_Call("X_AVM-DE_Dect1", "GetGenericDectEntry", __CCFB_Params("NewIndex", $i))
		If @error Then ContinueLoop
		ReDim $aOut[UBound($aOut) + 1][7]
		For $j = 0 To 6
			$aOut[UBound($aOut) - 1][$j] = _CCFB_GetValue($aRes, $aNames[$j])
		Next
	Next
	Return $aOut
EndFunc   ;==>_CCFB_DECT_GetHandsets

#EndRegion TR-064 telephony

#Region TR-064 answering machine (TAM)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_GetList
; Description ...: List of answering machines (X_AVM-DE_TAM:GetList).
; Return values .: 2D array, row 0 = column names: Index|Display|Enable|Name
; ===============================================================================================================================
Func _CCFB_TAM_GetList()
	Local $sXml = __CCFB_TR064_Get("X_AVM-DE_TAM1", "GetList", "NewTAMList")
	If @error Then
		Local $aE[1][4] = [["Index", "Display", "Enable", "Name"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Return __CCFB_XmlListToArray($sXml, "Item", "Index|Display|Enable|Name")
EndFunc   ;==>_CCFB_TAM_GetList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_GetInfo
; Description ...: Settings of an answering machine (GetInfo): NewEnable, NewName, NewMode, NewRingSeconds, NewPhoneNumbers ...
; ===============================================================================================================================
Func _CCFB_TAM_GetInfo($iTAM = 0)
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_TAM1", "GetInfo", __CCFB_Params("NewIndex", $iTAM))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_TAM_GetInfo

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_GetState / _CCFB_TAM_SetState
; Description ...: Answering machine switched on/off? (0/1, -1 on error) or switch it on/off. Replaces _FB_GetTAMState/_FB_SetTAMState.
; ===============================================================================================================================
Func _CCFB_TAM_GetState($iTAM = 0)
	Local $s = __CCFB_TR064_Get("X_AVM-DE_TAM1", "GetInfo", "NewEnable", __CCFB_Params("NewIndex", $iTAM))
	If @error Then Return SetError(@error, @extended, -1)
	Return Int($s)
EndFunc   ;==>_CCFB_TAM_GetState

Func _CCFB_TAM_SetState($iTAM, $bEnable)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_TAM1", "SetEnable", __CCFB_Params("NewIndex", $iTAM, "NewEnable", __CCFB_Bool($bEnable)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_TAM_SetState

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_GetMessages
; Description ...: Messages of an answering machine (GetMessageList).
; Return values .: 2D array, row 0 = column names: Index|Tam|Called|Date|Duration|Inbook|Name|New|Number|Path
;                  The audio file can be loaded with _CCFB_TAM_DownloadMessage.
; ===============================================================================================================================
Func _CCFB_TAM_GetMessages($iTAM = 0)
	Local $aE[1][10] = [["Index", "Tam", "Called", "Date", "Duration", "Inbook", "Name", "New", "Number", "Path"]]
	Local $sUrl = __CCFB_TR064_Get("X_AVM-DE_TAM1", "GetMessageList", "NewURL", __CCFB_Params("NewIndex", $iTAM))
	If @error Then Return SetError(@error, @extended, $aE)
	Local $sXml = _CCFB_TR064_GetUrl($sUrl)
	If @error Then Return SetError(@error, @extended, $aE)
	Return __CCFB_XmlListToArray($sXml, "Message", "Index|Tam|Called|Date|Duration|Inbook|Name|New|Number|Path")
EndFunc   ;==>_CCFB_TAM_GetMessages

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_DownloadMessage
; Description ...: Loads the audio file of a message (column "Path" from _CCFB_TAM_GetMessages) and saves it.
; ===============================================================================================================================
Func _CCFB_TAM_DownloadMessage($sPath, $sSaveAs)
	Local $iRet = _CCFB_TR064_DownloadPath($sPath, $sSaveAs)
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_TAM_DownloadMessage

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TR064_DownloadPath
; Description ...: Loads a file whose path is returned by TR-064 (TAM message, fax from the call list, contact picture) via
;                  the TR-064 port with a temporary URL SID (DeviceConfig:X_AVM-DE_CreateUrlSID).
; Parameters ....: $sPath   - e.g. "/download.lua?path=/data/tam/rec/rec.0.000" or just "/data/tam/rec/rec.0.000"
;                  $sSaveAs - target file; "" = return the data as binary
; Return values .: 1 or binary; on failure 0 and @error
; ===============================================================================================================================
Func _CCFB_TR064_DownloadPath($sPath, $sSaveAs = "")
	Local $sUrlSID = __CCFB_TR064_Get("DeviceConfig1", "X_AVM-DE_CreateUrlSID", "NewX_AVM-DE_UrlSID")
	If @error Then Return SetError(@error, @extended, 0)
	If Not StringInStr($sPath, "download.lua") And Not StringRegExp($sPath, "(?i)^https?://") Then $sPath = "/download.lua?path=" & $sPath
	Local $bData = _CCFB_TR064_GetUrl($sPath, $sUrlSID, False, True)
	If @error Or BinaryLen($bData) = 0 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "File could not be loaded: " & $sPath, 0))
	If $sSaveAs = "" Then Return $bData
	Local $hFile = FileOpen($sSaveAs, $FO_OVERWRITE + $FO_BINARY + $FO_CREATEPATH)
	If $hFile = -1 Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "File not writable: " & $sSaveAs, 0))
	FileWrite($hFile, $bData)
	FileClose($hFile)
	Return 1
EndFunc   ;==>_CCFB_TR064_DownloadPath

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_TAM_MarkMessage / _CCFB_TAM_DeleteMessage
; Description ...: Mark a message as read/unread or delete it.
; ===============================================================================================================================
Func _CCFB_TAM_MarkMessage($iTAM, $iMessage, $bRead = True)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_TAM1", "MarkMessage", __CCFB_Params("NewIndex", $iTAM, "NewMessageIndex", $iMessage, "NewMarkedAsRead", __CCFB_Bool($bRead)))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_TAM_MarkMessage

Func _CCFB_TAM_DeleteMessage($iTAM, $iMessage)
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_TAM1", "DeleteMessage", __CCFB_Params("NewIndex", $iTAM, "NewMessageIndex", $iMessage))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_TAM_DeleteMessage

#EndRegion TR-064 answering machine (TAM)

#Region TR-064 Smart Home (X_AVM-DE_Homeauto)

Global Const $__CCFB_HAFIELDS = "NewAIN|NewDeviceId|NewFunctionBitMask|NewFirmwareVersion|NewManufacturer|NewProductName|NewDeviceName|NewPresent|NewMultimeterIsEnabled|NewMultimeterIsValid|NewMultimeterPower|NewMultimeterEnergy|NewTemperatureIsEnabled|NewTemperatureIsValid|NewTemperatureCelsius|NewTemperatureOffset|NewSwitchIsEnabled|NewSwitchIsValid|NewSwitchState|NewSwitchMode|NewSwitchLock|NewHkrIsEnabled|NewHkrIsValid|NewHkrIsTemperature|NewHkrSetVentilStatus|NewHkrSetTemperature|NewHkrReduceVentilStatus|NewHkrReduceTemperature|NewHkrComfortVentilStatus|NewHkrComfortTemperature"

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_HomeAuto_GetDevices
; Description ...: Smart home devices via TR-064 (GetGenericDeviceInfos per index). Alternative to _CCFB_AHA_GetDeviceList.
; Return values .: 2D array, row 0 = column names (see $__CCFB_HAFIELDS, temperature/power in 0.1 °C / 0.01 W)
; ===============================================================================================================================
Func _CCFB_HomeAuto_GetDevices()
	Local $aF = StringSplit($__CCFB_HAFIELDS, "|", $STR_NOCOUNT)
	Local $aOut[1][UBound($aF)]
	For $j = 0 To UBound($aF) - 1
		$aOut[0][$j] = StringTrimLeft($aF[$j], 3)
	Next
	Local $iErr, $iExt
	$__g_bCCFB_ListScan = True
	For $i = 0 To 199
		Local $aRes = _CCFB_TR064_Call("X_AVM-DE_Homeauto1", "GetGenericDeviceInfos", __CCFB_Params("NewIndex", $i))
		$iErr = @error
		$iExt = @extended
		If $iErr Then ExitLoop
		ReDim $aOut[UBound($aOut) + 1][UBound($aF)]
		For $j = 0 To UBound($aF) - 1
			$aOut[UBound($aOut) - 1][$j] = _CCFB_GetValue($aRes, $aF[$j])
		Next
	Next
	$__g_bCCFB_ListScan = False
	; real errors (connection, login, rights) are passed on, only the end of the list is not an error
	If $iErr And Not __CCFB_IsListEnd($iErr, $iExt) Then Return SetError($iErr, $iExt, $aOut)
	$__g_sCCFB_LastError = ""
	Return $aOut
EndFunc   ;==>_CCFB_HomeAuto_GetDevices

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_HomeAuto_GetDevice
; Description ...: A smart home device by AIN (GetSpecificDeviceInfos). Returns a 2D array [Name][Value].
; ===============================================================================================================================
Func _CCFB_HomeAuto_GetDevice($sAIN)
	Local $aRes = _CCFB_TR064_Call("X_AVM-DE_Homeauto1", "GetSpecificDeviceInfos", __CCFB_Params("NewAIN", $sAIN))
	Return SetError(@error, @extended, $aRes)
EndFunc   ;==>_CCFB_HomeAuto_GetDevice

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_HomeAuto_SetSwitch
; Description ...: Switch a smart plug (SetSwitch). $vState: True/1/"ON", False/0/"OFF" or "TOGGLE".
; ===============================================================================================================================
Func _CCFB_HomeAuto_SetSwitch($sAIN, $vState)
	Local $sState = StringUpper(String($vState))
	If $sState <> "TOGGLE" Then $sState = (__CCFB_Bool($vState) ? "ON" : "OFF")
	Local $iRet = __CCFB_TR064_Do("X_AVM-DE_Homeauto1", "SetSwitch", __CCFB_Params("NewAIN", $sAIN, "NewSwitchState", $sState))
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_HomeAuto_SetSwitch

#EndRegion TR-064 Smart Home (X_AVM-DE_Homeauto)

#Region Web interface (raw access)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_WebRequest
; Description ...: General request to the web interface with the SID appended automatically.
; Syntax ........: _CCFB_WebRequest($sPath [, $vParams = "" [, $sMethod = "POST" [, $bAddSID = True [, $bEncode = True]]]])
; Parameters ....: $sPath   - path, e.g. "/data.lua"
;                  $vParams - 2D array [Name][Value] or ready-made string "a=1&b=2"
;                  $sMethod - "POST" or "GET"
;                  $bAddSID - True = add sid=... (logs in if necessary)
;                  $bEncode - True = URL-encode the values of the array (no effect for a ready-made string)
; Return values .: Response text, @extended = HTTP status
; Remarks .......: If the SID has expired (HTTP 403 or login response), the UDF logs in again once when AutoRelogin is on.
; ===============================================================================================================================
Func _CCFB_WebRequest($sPath, $vParams = "", $sMethod = "POST", $bAddSID = True, $bEncode = True)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, __CCFB_Err($CCFB_ERR_NOSESSION, 0, "no session", ""))
	If $bAddSID And __CCFB_EnsureSID() = 0 Then Return SetError(@error, @extended, "")
	Local $sResp
	For $iTry = 1 To 2
		Local $sQuery = __CCFB_BuildQuery($vParams, $bEncode)
		If $bAddSID Then $sQuery = "sid=" & __CCFB_S($__CCFB_S_SID) & ($sQuery = "" ? "" : "&" & $sQuery)
		If StringUpper($sMethod) = "GET" Then
			$sResp = __CCFB_Http("GET", __CCFB_WebBase() & $sPath & ($sQuery = "" ? "" : (StringInStr($sPath, "?") ? "&" : "?") & $sQuery))
		Else
			$sResp = __CCFB_Http(StringUpper($sMethod), __CCFB_WebBase() & $sPath, $sQuery, "Content-Type: application/x-www-form-urlencoded")
		EndIf
		If @error Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "")
		If $bAddSID And $iTry = 1 And __CCFB_IsLoginResponse($sResp) Then
			If __CCFB_Relogin() Then ContinueLoop
		EndIf
		ExitLoop
	Next
	Return SetError(0, $__g_iCCFB_LastStatus, $sResp)
EndFunc   ;==>_CCFB_WebRequest

; Detects responses indicating an expired SID
Func __CCFB_IsLoginResponse($sResp)
	If $__g_iCCFB_LastStatus = 403 Then Return True
	If StringInStr($sResp, '"sid":"0000000000000000"') Then Return True
	If StringRegExp($sResp, '(?i)"pid"\s*:\s*"login"') Then Return True
	If StringInStr($sResp, "<SessionInfo>") And StringInStr($sResp, "<SID>0000000000000000</SID>") Then Return True
	Return False
EndFunc   ;==>__CCFB_IsLoginResponse

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_DataLua
; Description ...: Retrieves a page via /data.lua (this is how the web interface works internally). Usually returns JSON.
; Parameters ....: $sPage   - page name, e.g. "overview", "netDev", "boxname", "kids_blacklist"
;                  $vParams - further parameters (2D array or string)
; Remarks .......: Not officially documented, pages and parameters may change with every FRITZ!OS version.
;                  They can be found with the browser's developer tools (F12, network tab).
; ===============================================================================================================================
Func _CCFB_DataLua($sPage, $vParams = "")
	Local $sExtra = __CCFB_BuildQuery($vParams, True)
	Local $sResp = _CCFB_WebRequest("/data.lua", "xhr=1&lang=de&page=" & _CCFB_UrlEncode($sPage) & ($sExtra = "" ? "" : "&" & $sExtra))
	Return SetError(@error, @extended, $sResp)
EndFunc   ;==>_CCFB_DataLua

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_QueryLua
; Description ...: Queries internal variables via /query.lua, e.g. "CPUTEMP=cpu:status/StatTemperature". Returns JSON.
; ===============================================================================================================================
Func _CCFB_QueryLua($sQuery)
	Local $sResp = _CCFB_WebRequest("/query.lua", $sQuery, "GET")
	Return SetError(@error, @extended, $sResp)
EndFunc   ;==>_CCFB_QueryLua

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_ApiRequest
; Description ...: Request to the REST API /api/v0/... (FRITZ!OS 7.5x/8.x) with header "Authorization: AVM-SID <sid>".
; Parameters ....: $sMethod - "GET", "PUT", "POST", "DELETE"
;                  $sPath   - path below /api/v0, e.g. "/smarthome/overview" or "/generic/vpn"
;                  $sJson   - request body (JSON) for PUT/POST
; Return values .: Response (usually JSON), @extended = HTTP status. Error on HTTP >= 400: @error = $CCFB_ERR_HTTP.
; ===============================================================================================================================
Func _CCFB_ApiRequest($sMethod, $sPath, $sJson = "")
	If __CCFB_EnsureSID() = 0 Then Return SetError(@error, @extended, "")
	If StringLeft($sPath, 1) <> "/" Then $sPath = "/" & $sPath
	Local $sResp
	For $iTry = 1 To 2
		Local $sHeaders = "Authorization: AVM-SID " & __CCFB_S($__CCFB_S_SID) & @CRLF & "Accept: application/json"
		If $sJson <> "" Then $sHeaders &= @CRLF & "Content-Type: application/json"
		$sResp = __CCFB_Http(StringUpper($sMethod), __CCFB_WebBase() & "/api/v0" & $sPath, $sJson, $sHeaders)
		If @error Then Return SetError($CCFB_ERR_HTTP, 0, "")
		If ($__g_iCCFB_LastStatus = 401 Or $__g_iCCFB_LastStatus = 403) And $iTry = 1 Then
			If __CCFB_Relogin() Then ContinueLoop
		EndIf
		ExitLoop
	Next
	If $__g_iCCFB_LastStatus >= 400 Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, "API " & $sMethod & " " & $sPath & ": HTTP " & $__g_iCCFB_LastStatus & " " & StringLeft($sResp, 300), $sResp))
	Return SetError(0, $__g_iCCFB_LastStatus, $sResp)
EndFunc   ;==>_CCFB_ApiRequest

; Unix time (UTC, seconds)
Func __CCFB_UnixTime()
	Local $tFT = DllStructCreate("uint64")
	DllCall("kernel32.dll", "none", "GetSystemTimeAsFileTime", "struct*", $tFT)
	Return Int((DllStructGetData($tFT, 1) - 116444736000000000) / 10000000)
EndFunc   ;==>__CCFB_UnixTime

#EndRegion Web interface (raw access)

#Region AHA HTTP interface (smart home)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_Command
; Description ...: Executes a command of the AHA HTTP interface (/webservices/homeautoswitch.lua).
; Parameters ....: $sCmd    - switchcmd, e.g. "getswitchlist", "setswitchon", "getdevicelistinfos"
;                  $sAIN    - AIN/identifier of the device, group, template or routine (spaces allowed)
;                  $sExtra  - further parameters, already as "name=value&..." (values URL-encoded)
; Return values .: Response text (text responses without trailing line break), @extended = HTTP status
; Remarks .......: According to FRITZ!, the AHA interface is frozen; for new projects the Smart Home REST API
;                  (_CCFB_SHRest_*) is recommended. The AHA interface remains available in FRITZ!OS.
;                  The user needs the "Smart Home" right.
; ===============================================================================================================================
Func _CCFB_AHA_Command($sCmd, $sAIN = "", $sExtra = "")
	Local $sQuery = "switchcmd=" & $sCmd
	If $sAIN <> "" Then $sQuery &= "&ain=" & _CCFB_UrlEncode($sAIN)
	If $sExtra <> "" Then $sQuery &= "&" & $sExtra
	Local $sResp = _CCFB_WebRequest("/webservices/homeautoswitch.lua", $sQuery, "GET")
	If @error Then Return SetError(@error, @extended, "")
	Local $iStatus = $__g_iCCFB_LastStatus
	If $iStatus = 400 Then Return SetError($CCFB_ERR_PARAM, 400, __CCFB_Err($CCFB_ERR_PARAM, 400, "AHA " & $sCmd & ": invalid request (HTTP 400)", ""))
	If $iStatus = 403 Then Return SetError($CCFB_ERR_NOTLOGGEDIN, 403, __CCFB_Err($CCFB_ERR_NOTLOGGEDIN, 403, "AHA " & $sCmd & ": SID invalid or no smart home right (HTTP 403)", ""))
	If $iStatus = 500 Then Return SetError($CCFB_ERR_FAILED, 500, __CCFB_Err($CCFB_ERR_FAILED, 500, "AHA " & $sCmd & ": internal error of the box (HTTP 500)", ""))
	If $iStatus <> 200 Then Return SetError($CCFB_ERR_HTTP, $iStatus, __CCFB_Err($CCFB_ERR_HTTP, $iStatus, "AHA " & $sCmd & ": HTTP " & $iStatus, ""))
	If Not StringInStr($sResp, "<") Then $sResp = StringStripWS($sResp, 3)
	Return SetError(0, $iStatus, $sResp)
EndFunc   ;==>_CCFB_AHA_Command

; Number from an AHA response; "inval" -> @error = $CCFB_ERR_FAILED
Func __CCFB_AHA_Num($sCmd, $sAIN, $sExtra = "")
	Local $s = _CCFB_AHA_Command($sCmd, $sAIN, $sExtra)
	If @error Then Return SetError(@error, @extended, -1)
	If $s = "inval" Or $s = "" Then Return SetError($CCFB_ERR_FAILED, 0, __CCFB_Err($CCFB_ERR_FAILED, 0, "AHA " & $sCmd & ": value unknown (inval)", -1))
	Return Number($s)
EndFunc   ;==>__CCFB_AHA_Num

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetSwitchList
; Description ...: AINs of all smart plugs as 1D array.
; ===============================================================================================================================
Func _CCFB_AHA_GetSwitchList()
	Local $aOut[0]
	Local $s = _CCFB_AHA_Command("getswitchlist")
	If @error Then Return SetError(@error, @extended, $aOut)
	If $s = "" Then Return $aOut
	Return StringSplit($s, ",", $STR_NOCOUNT)
EndFunc   ;==>_CCFB_AHA_GetSwitchList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetSwitch / _CCFB_AHA_ToggleSwitch
; Description ...: Switch a plug on/off or toggle it. Returns the new state (0/1), -1 on error.
; ===============================================================================================================================
Func _CCFB_AHA_SetSwitch($sAIN, $bOn)
	Local $i = __CCFB_AHA_Num(__CCFB_Bool($bOn) ? "setswitchon" : "setswitchoff", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_SetSwitch

Func _CCFB_AHA_ToggleSwitch($sAIN)
	Local $i = __CCFB_AHA_Num("setswitchtoggle", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_ToggleSwitch

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetSwitchState / _CCFB_AHA_GetSwitchPresent / _CCFB_AHA_GetSwitchPower / _CCFB_AHA_GetSwitchEnergy
; Description ...: Switch state (0/1), connected (0/1), current power in mW, energy since commissioning in Wh.
;                  If the value is unknown: -1 and @error = $CCFB_ERR_FAILED.
; ===============================================================================================================================
Func _CCFB_AHA_GetSwitchState($sAIN)
	Local $i = __CCFB_AHA_Num("getswitchstate", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_GetSwitchState

Func _CCFB_AHA_GetSwitchPresent($sAIN)
	Local $i = __CCFB_AHA_Num("getswitchpresent", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_GetSwitchPresent

Func _CCFB_AHA_GetSwitchPower($sAIN)
	Local $i = __CCFB_AHA_Num("getswitchpower", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_GetSwitchPower

Func _CCFB_AHA_GetSwitchEnergy($sAIN)
	Local $i = __CCFB_AHA_Num("getswitchenergy", $sAIN)
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_GetSwitchEnergy

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetName / _CCFB_AHA_SetName
; Description ...: Read the name of an actuator (getswitchname) or rename a device/group/template (setname, max. 40 bytes).
; Remarks .......: setname requires the smart home AND app right ("Restricted FRITZ!Box settings for apps").
; ===============================================================================================================================
Func _CCFB_AHA_GetName($sAIN)
	Local $s = _CCFB_AHA_Command("getswitchname", $sAIN)
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_AHA_GetName

Func _CCFB_AHA_SetName($sAIN, $sName)
	Local $s = _CCFB_AHA_Command("setname", $sAIN, "name=" & _CCFB_UrlEncode($sName))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetName

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetTemperature
; Description ...: Last measured temperature in °C (device with temperature sensor).
; ===============================================================================================================================
Func _CCFB_AHA_GetTemperature($sAIN)
	Local $i = __CCFB_AHA_Num("gettemperature", $sAIN)
	If @error Then Return SetError(@error, @extended, -999)
	Return $i / 10
EndFunc   ;==>_CCFB_AHA_GetTemperature

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_HkrToCelsius / _CCFB_AHA_CelsiusToHkr
; Description ...: Conversion of radiator controller values: 16..56 = 8..28 °C in 0.5 °C steps, 253 = OFF, 254 = ON.
;                  _CCFB_AHA_HkrToCelsius returns the °C number or "OFF"/"ON"; _CCFB_AHA_CelsiusToHkr accepts a number, "OFF", "ON".
; ===============================================================================================================================
Func _CCFB_AHA_HkrToCelsius($iValue)
	$iValue = Int($iValue)
	If $iValue = 253 Then Return "OFF"
	If $iValue = 254 Then Return "ON"
	Return $iValue / 2
EndFunc   ;==>_CCFB_AHA_HkrToCelsius

Func _CCFB_AHA_CelsiusToHkr($vCelsius)
	If IsString($vCelsius) Then
		If StringUpper($vCelsius) = "OFF" Then Return 253
		If StringUpper($vCelsius) = "ON" Then Return 254
		$vCelsius = Number(StringReplace($vCelsius, ",", "."))
	EndIf
	Local $iVal = Round($vCelsius * 2)
	If $iVal < 16 Then $iVal = 16
	If $iVal > 56 Then $iVal = 56
	Return $iVal
EndFunc   ;==>_CCFB_AHA_CelsiusToHkr

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetHkrSetTemperature / _CCFB_AHA_GetHkrComfort / _CCFB_AHA_GetHkrEco
; Description ...: Set point, comfort and economy temperature of a radiator controller in °C (or "OFF"/"ON").
; ===============================================================================================================================
Func _CCFB_AHA_GetHkrSetTemperature($sAIN)
	Local $i = __CCFB_AHA_Num("gethkrtsoll", $sAIN)
	If @error Then Return SetError(@error, @extended, "")
	Return _CCFB_AHA_HkrToCelsius($i)
EndFunc   ;==>_CCFB_AHA_GetHkrSetTemperature

Func _CCFB_AHA_GetHkrComfort($sAIN)
	Local $i = __CCFB_AHA_Num("gethkrkomfort", $sAIN)
	If @error Then Return SetError(@error, @extended, "")
	Return _CCFB_AHA_HkrToCelsius($i)
EndFunc   ;==>_CCFB_AHA_GetHkrComfort

Func _CCFB_AHA_GetHkrEco($sAIN)
	Local $i = __CCFB_AHA_Num("gethkrabsenk", $sAIN)
	If @error Then Return SetError(@error, @extended, "")
	Return _CCFB_AHA_HkrToCelsius($i)
EndFunc   ;==>_CCFB_AHA_GetHkrEco

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetHkrTemperature
; Description ...: Sets the set point temperature of a radiator controller. $vCelsius: 8 to 28 (0.5 steps) or "OFF"/"ON".
; ===============================================================================================================================
Func _CCFB_AHA_SetHkrTemperature($sAIN, $vCelsius)
	_CCFB_AHA_Command("sethkrtsoll", $sAIN, "param=" & _CCFB_AHA_CelsiusToHkr($vCelsius))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetHkrTemperature

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetHkrBoost / _CCFB_AHA_SetHkrWindowOpen
; Description ...: Activate boost or window-open mode for $iSeconds seconds (max. 24 h), 0 = end.
; Return values .: End time (Unix time) according to the box, -1 on error
; ===============================================================================================================================
Func _CCFB_AHA_SetHkrBoost($sAIN, $iSeconds)
	Local $i = __CCFB_AHA_Num("sethkrboost", $sAIN, "endtimestamp=" & ($iSeconds > 0 ? __CCFB_UnixTime() + Int($iSeconds) : 0))
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_SetHkrBoost

Func _CCFB_AHA_SetHkrWindowOpen($sAIN, $iSeconds)
	Local $i = __CCFB_AHA_Num("sethkrwindowopen", $sAIN, "endtimestamp=" & ($iSeconds > 0 ? __CCFB_UnixTime() + Int($iSeconds) : 0))
	Return SetError(@error, @extended, $i)
EndFunc   ;==>_CCFB_AHA_SetHkrWindowOpen

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetSimpleOnOff
; Description ...: Device/lamp on (1), off (0) or toggle (2) (setsimpleonoff).
; ===============================================================================================================================
Func _CCFB_AHA_SetSimpleOnOff($sAIN, $iOnOff)
	_CCFB_AHA_Command("setsimpleonoff", $sAIN, "onoff=" & Int($iOnOff))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetSimpleOnOff

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetLevel / _CCFB_AHA_SetLevelPercentage
; Description ...: Set dimming/blind level: 0..255 or 0..100 %.
; ===============================================================================================================================
Func _CCFB_AHA_SetLevel($sAIN, $iLevel)
	_CCFB_AHA_Command("setlevel", $sAIN, "level=" & Int($iLevel))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetLevel

Func _CCFB_AHA_SetLevelPercentage($sAIN, $iPercent)
	_CCFB_AHA_Command("setlevelpercentage", $sAIN, "level=" & Int($iPercent))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetLevelPercentage

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetColor / _CCFB_AHA_SetUnmappedColor / _CCFB_AHA_SetColorTemperature
; Description ...: Lamp color (hue 0..359, saturation 0..255; setcolor only with values from getcolordefaults) or
;                  color temperature in Kelvin (2700..6500).
; ===============================================================================================================================
Func _CCFB_AHA_SetColor($sAIN, $iHue, $iSaturation, $iDuration = 0)
	_CCFB_AHA_Command("setcolor", $sAIN, "hue=" & Int($iHue) & "&saturation=" & Int($iSaturation) & "&duration=" & Int($iDuration))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetColor

Func _CCFB_AHA_SetUnmappedColor($sAIN, $iHue, $iSaturation, $iDuration = 0)
	_CCFB_AHA_Command("setunmappedcolor", $sAIN, "hue=" & Int($iHue) & "&saturation=" & Int($iSaturation) & "&duration=" & Int($iDuration))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetUnmappedColor

Func _CCFB_AHA_SetColorTemperature($sAIN, $iKelvin, $iDuration = 0)
	_CCFB_AHA_Command("setcolortemperature", $sAIN, "temperature=" & Int($iKelvin) & "&duration=" & Int($iDuration))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetColorTemperature

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetColorDefaults
; Description ...: Suggested values for colors/color temperatures (XML <colordefaults>).
; ===============================================================================================================================
Func _CCFB_AHA_GetColorDefaults()
	Local $s = _CCFB_AHA_Command("getcolordefaults")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_AHA_GetColorDefaults

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_SetBlind
; Description ...: Control a blind: $sTarget = "open", "close" or "stop".
; ===============================================================================================================================
Func _CCFB_AHA_SetBlind($sAIN, $sTarget)
	$sTarget = StringLower($sTarget)
	If $sTarget <> "open" And $sTarget <> "close" And $sTarget <> "stop" Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "SetBlind: target must be open, close or stop", 0))
	_CCFB_AHA_Command("setblind", $sAIN, "target=" & $sTarget)
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetBlind

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetDeviceListInfos / _CCFB_AHA_GetDeviceInfos / _CCFB_AHA_GetBasicDeviceStats
; Description ...: Raw XML of all devices (getdevicelistinfos), of one device (getdeviceinfos) or its statistics.
; ===============================================================================================================================
Func _CCFB_AHA_GetDeviceListInfos()
	Local $s = _CCFB_AHA_Command("getdevicelistinfos")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_AHA_GetDeviceListInfos

Func _CCFB_AHA_GetDeviceInfos($sAIN)
	Local $s = _CCFB_AHA_Command("getdeviceinfos", $sAIN)
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_AHA_GetDeviceInfos

Func _CCFB_AHA_GetBasicDeviceStats($sAIN)
	Local $s = _CCFB_AHA_Command("getbasicdevicestats", $sAIN)
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_AHA_GetBasicDeviceStats

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetDeviceList
; Description ...: All smart home devices and groups as a table (from getdevicelistinfos).
; Return values .: 2D array, row 0 = column names:
;                  Kind|Identifier|ID|FunctionBitmask|FWVersion|ProductName|Name|Present|Battery|BatteryLow|SwitchState|
;                  SwitchMode|PowerW|EnergyWh|VoltageV|TemperatureC|HkrIst|HkrSoll|HkrKomfort|HkrAbsenk|SimpleOnOff|LevelPercent|Humidity
;                  Power/voltage/temperature are already converted (W, V, °C); HKR values in °C or "OFF"/"ON".
; Remarks .......: functionbitmask: bit 4 alarm, 6 radiator controller, 7 energy meter, 8 temperature, 9 smart plug,
;                  10 DECT repeater, 11 microphone, 13 HAN-FUN unit, 15 on/off, 16 level, 17 color, 18 blind, 20 humidity
; ===============================================================================================================================
Func _CCFB_AHA_GetDeviceList()
	Local $aHead[23] = ["Kind", "Identifier", "ID", "FunctionBitmask", "FWVersion", "ProductName", "Name", "Present", "Battery", "BatteryLow", _
			"SwitchState", "SwitchMode", "PowerW", "EnergyWh", "VoltageV", "TemperatureC", "HkrIst", "HkrSoll", "HkrKomfort", "HkrAbsenk", "SimpleOnOff", "LevelPercent", "Humidity"]
	Local $aOut[1][23]
	For $j = 0 To 22
		$aOut[0][$j] = $aHead[$j]
	Next
	Local $sXml = _CCFB_AHA_GetDeviceListInfos()
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $aDev = __CCFB_XmlBlocks($sXml, "device")
	Local $aGrp = __CCFB_XmlBlocks($sXml, "group")
	Local $iTotal = UBound($aDev) + UBound($aGrp)
	ReDim $aOut[$iTotal + 1][23]
	For $i = 0 To $iTotal - 1
		Local $sBlock = ($i < UBound($aDev)) ? $aDev[$i] : $aGrp[$i - UBound($aDev)]
		Local $sOpen = StringRegExpReplace($sBlock, "(?s)^(<[^>]*>).*$", "$1")
		Local $r = $i + 1
		$aOut[$r][0] = ($i < UBound($aDev)) ? "device" : "group"
		$aOut[$r][1] = __CCFB_XmlAttr($sOpen, "identifier")
		$aOut[$r][2] = __CCFB_XmlAttr($sOpen, "id")
		$aOut[$r][3] = __CCFB_XmlAttr($sOpen, "functionbitmask")
		$aOut[$r][4] = __CCFB_XmlAttr($sOpen, "fwversion")
		$aOut[$r][5] = __CCFB_XmlAttr($sOpen, "productname")
		; Name/present directly below <device> (not the <name> of a <button>)
		Local $sTop = StringRegExpReplace($sBlock, "(?is)<(button|etsiunitinfo)\b.*?</\1>", "")
		$aOut[$r][6] = __CCFB_XmlGet($sTop, "name")
		$aOut[$r][7] = __CCFB_XmlGet($sTop, "present")
		$aOut[$r][8] = __CCFB_XmlGet(StringRegExpReplace($sTop, "(?is)<hkr\b.*?</hkr>", ""), "battery")
		$aOut[$r][9] = __CCFB_XmlGet(StringRegExpReplace($sTop, "(?is)<hkr\b.*?</hkr>", ""), "batterylow")
		Local $sSw = __CCFB_XmlGet($sBlock, "switch", False)
		If Not @error Then
			$aOut[$r][10] = __CCFB_XmlGet($sSw, "state")
			$aOut[$r][11] = __CCFB_XmlGet($sSw, "mode")
		EndIf
		Local $sPm = __CCFB_XmlGet($sBlock, "powermeter", False)
		If Not @error Then
			Local $sV = __CCFB_XmlGet($sPm, "power")
			$aOut[$r][12] = ($sV = "") ? "" : Number($sV) / 1000
			$aOut[$r][13] = __CCFB_XmlGet($sPm, "energy")
			$sV = __CCFB_XmlGet($sPm, "voltage")
			$aOut[$r][14] = ($sV = "") ? "" : Number($sV) / 1000
		EndIf
		Local $sTemp = __CCFB_XmlGet($sBlock, "temperature", False)
		If Not @error Then
			Local $sC = __CCFB_XmlGet($sTemp, "celsius")
			$aOut[$r][15] = ($sC = "") ? "" : Number($sC) / 10
		EndIf
		Local $sHkr = __CCFB_XmlGet($sBlock, "hkr", False)
		If Not @error Then
			Local $aHk[4] = ["tist", "tsoll", "komfort", "absenk"]
			For $k = 0 To 3
				Local $sH = __CCFB_XmlGet($sHkr, $aHk[$k])
				$aOut[$r][16 + $k] = ($sH = "") ? "" : _CCFB_AHA_HkrToCelsius($sH)
			Next
			If $aOut[$r][8] = "" Then $aOut[$r][8] = __CCFB_XmlGet($sHkr, "battery")
			If $aOut[$r][9] = "" Then $aOut[$r][9] = __CCFB_XmlGet($sHkr, "batterylow")
		EndIf
		Local $sSo = __CCFB_XmlGet($sBlock, "simpleonoff", False)
		If Not @error Then $aOut[$r][20] = __CCFB_XmlGet($sSo, "state")
		Local $sLv = __CCFB_XmlGet($sBlock, "levelcontrol", False)
		If Not @error Then $aOut[$r][21] = __CCFB_XmlGet($sLv, "levelpercentage")
		Local $sHu = __CCFB_XmlGet($sBlock, "humidity", False)
		If Not @error Then $aOut[$r][22] = __CCFB_XmlGet($sHu, "rel_humidity")
	Next
	Return $aOut
EndFunc   ;==>_CCFB_AHA_GetDeviceList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetTemplateList / _CCFB_AHA_ApplyTemplate
; Description ...: Templates (row 0 = column names: Identifier|ID|FunctionBitmask|Name) or apply a template.
; ===============================================================================================================================
Func _CCFB_AHA_GetTemplateList()
	Local $s = _CCFB_AHA_Command("gettemplatelistinfos")
	If @error Then
		Local $aE[1][4] = [["Identifier", "ID", "FunctionBitmask", "Name"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Local $aT = __CCFB_XmlListToArray($s, "template", "@identifier|@id|@functionbitmask|name")
	$aT[0][0] = "Identifier"
	$aT[0][1] = "ID"
	$aT[0][2] = "FunctionBitmask"
	$aT[0][3] = "Name"
	Return $aT
EndFunc   ;==>_CCFB_AHA_GetTemplateList

Func _CCFB_AHA_ApplyTemplate($sTemplateAIN)
	_CCFB_AHA_Command("applytemplate", $sTemplateAIN)
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_ApplyTemplate

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_AHA_GetTriggerList / _CCFB_AHA_SetTriggerActive
; Description ...: Routines (row 0 = column names: Identifier|Active|Name) or enable/disable a routine.
; ===============================================================================================================================
Func _CCFB_AHA_GetTriggerList()
	Local $s = _CCFB_AHA_Command("gettriggerlistinfos")
	If @error Then
		Local $aE[1][3] = [["Identifier", "Active", "Name"]]
		Return SetError(@error, @extended, $aE)
	EndIf
	Local $aT = __CCFB_XmlListToArray($s, "trigger", "@identifier|@active|name")
	$aT[0][0] = "Identifier"
	$aT[0][1] = "Active"
	$aT[0][2] = "Name"
	Return $aT
EndFunc   ;==>_CCFB_AHA_GetTriggerList

Func _CCFB_AHA_SetTriggerActive($sTriggerAIN, $bActive)
	_CCFB_AHA_Command("settriggeractive", $sTriggerAIN, "active=" & __CCFB_Bool($bActive))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_AHA_SetTriggerActive

#EndRegion AHA HTTP interface (smart home)

#Region Smart Home REST API (/api/v0/smarthome, FRITZ!OS 8.20 or newer)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_Get / _CCFB_SHRest_Put / _CCFB_SHRest_Post
; Description ...: General access to the Smart Home REST API. $sPath relative to /api/v0/smarthome, e.g. "/overview/units".
; Return values .: JSON text (PUT/POST usually return an empty body on success), @extended = HTTP status
; Remarks .......: Specification: https://fritz.support/resources/SmarthomeRestApiFRITZOS85.html (FRITZ!OS 8.50).
;                  A JSON UDF is recommended for parsing the JSON (e.g. JSON.au3 by AspirinJunkie).
; ===============================================================================================================================
Func _CCFB_SHRest_Get($sPath)
	Local $s = _CCFB_ApiRequest("GET", "/smarthome" & __CCFB_SHPath($sPath))
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_Get

Func _CCFB_SHRest_Put($sPath, $sJson)
	Local $s = _CCFB_ApiRequest("PUT", "/smarthome" & __CCFB_SHPath($sPath), $sJson)
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_Put

Func _CCFB_SHRest_Post($sPath, $sJson)
	Local $s = _CCFB_ApiRequest("POST", "/smarthome" & __CCFB_SHPath($sPath), $sJson)
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_Post

Func __CCFB_SHPath($sPath)
	If StringLeft($sPath, 1) <> "/" Then $sPath = "/" & $sPath
	Return $sPath
EndFunc   ;==>__CCFB_SHPath

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_GetOverview / _GetDevices / _GetUnits / _GetGroups / _GetTemplates / _GetTriggers / _GetUnit
; Description ...: Read access to the overview (JSON).
; ===============================================================================================================================
Func _CCFB_SHRest_GetOverview()
	Local $s = _CCFB_SHRest_Get("/overview")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetOverview

Func _CCFB_SHRest_GetDevices()
	Local $s = _CCFB_SHRest_Get("/overview/devices")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetDevices

Func _CCFB_SHRest_GetUnits()
	Local $s = _CCFB_SHRest_Get("/overview/units")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetUnits

Func _CCFB_SHRest_GetGroups()
	Local $s = _CCFB_SHRest_Get("/overview/groups")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetGroups

Func _CCFB_SHRest_GetTemplates()
	Local $s = _CCFB_SHRest_Get("/overview/templates")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetTemplates

Func _CCFB_SHRest_GetTriggers()
	Local $s = _CCFB_SHRest_Get("/overview/triggers")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetTriggers

Func _CCFB_SHRest_GetUnit($sUID)
	Local $s = _CCFB_SHRest_Get("/overview/units/" & _CCFB_UrlEncode($sUID))
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_SHRest_GetUnit

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_SetOnOff
; Description ...: Switch a unit (plug, lamp, group) on/off (onOffInterface.active).
; ===============================================================================================================================
Func _CCFB_SHRest_SetOnOff($sUID, $bOn)
	_CCFB_SHRest_Put("/overview/units/" & _CCFB_UrlEncode($sUID), '{"interfaces":{"onOffInterface":{"active":' & (__CCFB_Bool($bOn) ? "true" : "false") & '}}}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_SHRest_SetOnOff

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_SetLevel
; Description ...: Set the level (brightness/blind position) of a unit in percent (0..100).
; ===============================================================================================================================
Func _CCFB_SHRest_SetLevel($sUID, $iPercent)
	_CCFB_SHRest_Put("/overview/units/" & _CCFB_UrlEncode($sUID), '{"interfaces":{"levelControlInterface":{"level":' & Int($iPercent) & '}}}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_SHRest_SetLevel

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_SetTemperature
; Description ...: Set the set point temperature of a thermostat: number in °C or "on"/"off".
; ===============================================================================================================================
Func _CCFB_SHRest_SetTemperature($sUID, $vCelsius)
	Local $sTemp
	If IsString($vCelsius) And (StringLower($vCelsius) = "on" Or StringLower($vCelsius) = "off") Then
		$sTemp = '{"mode":"' & StringLower($vCelsius) & '"}'
	Else
		$sTemp = '{"mode":"temperature","celsius":' & StringReplace(String(Number(StringReplace(String($vCelsius), ",", "."))), ",", ".") & '}'
	EndIf
	_CCFB_SHRest_Put("/overview/units/" & _CCFB_UrlEncode($sUID), '{"interfaces":{"thermostatInterface":{"setPointTemperature":' & $sTemp & '}}}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_SHRest_SetTemperature

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_SetBlind
; Description ...: Move a blind unit: "moveUp", "moveDown" or "stop".
; ===============================================================================================================================
Func _CCFB_SHRest_SetBlind($sUID, $sAction)
	_CCFB_SHRest_Put("/overview/units/" & _CCFB_UrlEncode($sUID), '{"interfaces":{"blindInterface":{"blindAction":"' & __CCFB_JsonEscape($sAction) & '"}}}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_SHRest_SetBlind

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SHRest_ApplyTemplate
; Description ...: Apply a template/scenario (POST /overview/templates/{UID}).
; ===============================================================================================================================
Func _CCFB_SHRest_ApplyTemplate($sUID)
	_CCFB_SHRest_Post("/overview/templates/" & _CCFB_UrlEncode($sUID), '{"triggerEvent":true}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_SHRest_ApplyTemplate

#EndRegion Smart Home REST API (/api/v0/smarthome, FRITZ!OS 8.20 or newer)

#Region Web interface functions (data.lua, unofficial)

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_GetBoxName / _CCFB_Web_SetBoxName
; Description ...: Read or set the name of the FRITZ!Box (Home Network > Network > FRITZ!Box Name).
; Remarks .......: The name is also used for WLAN, home network sharing, media server, MyFRITZ!, guest access and DECT.
;                  A name, once set, cannot be cleared again. (data.lua page=boxname, unofficial)
; ===============================================================================================================================
Func _CCFB_Web_GetBoxName()
	Local $s = _CCFB_DataLua("boxname", "type=all&no_sidrenew=")
	If @error Then Return SetError(@error, @extended, "")
	Local $sName = __CCFB_JsonGet($s, "boxname")
	If Not @error And $sName <> "" Then Return $sName
	; older format: "name":"boxname","value":"..."
	Local $aM = StringRegExp($s, '"name"\s*:\s*"boxname"\s*,\s*"value"\s*:\s*"((?:[^"\\]|\\.)*)"', $STR_REGEXPARRAYMATCH)
	If Not @error Then Return __CCFB_JsonUnescape($aM[0])
	$sName = __CCFB_JsonGet($s, "value")
	If Not @error Then Return $sName
	Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "Box name not found in the response", ""))
EndFunc   ;==>_CCFB_Web_GetBoxName

Func _CCFB_Web_SetBoxName($sName)
	If StringStripWS($sName, 3) = "" Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "Box name must not be empty", 0))
	_CCFB_DataLua("boxname", __CCFB_Params("boxname", $sName, "apply", "", "confirmed", ""))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_SetBoxName

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_FilterList_Get
; Description ...: Reads the parental control list of blocked (blacklist) or allowed (whitelist) websites.
; Parameters ....: $sType - "black" (default) or "white"
; Return values .: 1D array of the entries (empty if the list is empty)
; ===============================================================================================================================
Func _CCFB_Web_FilterList_Get($sType = "black")
	Local $aOut[0]
	Local $s = _CCFB_DataLua("kids_" & $sType & "list", "xhrId=all&lp=kids_" & $sType & "list")
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $aM = StringRegExp($s, '"url"\s*:\s*"((?:[^"\\]|\\.)*)"', $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return $aOut
	For $i = 0 To UBound($aM) - 1
		$aM[$i] = __CCFB_JsonUnescape($aM[$i])
	Next
	Return $aM
EndFunc   ;==>_CCFB_Web_FilterList_Get

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_FilterList_Set
; Description ...: Replaces the parental control black- or whitelist (duplicates are removed).
; Parameters ....: $vList - 1D array or text with one entry per line; "" or an empty array clears the list
;                  $sType - "black" or "white"
; Return values .: Number of entries according to the box, @error = $CCFB_ERR_FAILED on mismatch
; ===============================================================================================================================
Func _CCFB_Web_FilterList_Set($vList, $sType = "black")
	Local $aList
	If IsArray($vList) Then
		$aList = $vList
	ElseIf StringStripWS($vList, 8) = "" Then
		Local $aE[0]
		$aList = $aE
	Else
		$aList = StringSplit(StringStripCR($vList), @LF, $STR_NOCOUNT)
	EndIf
	Local $sJoined = "", $sSeen = "|", $iCount = 0
	For $i = 0 To UBound($aList) - 1
		Local $sEntry = StringStripWS($aList[$i], 3)
		If $sEntry = "" Or StringInStr($sSeen, "|" & $sEntry & "|") Then ContinueLoop
		$sSeen &= $sEntry & "|"
		$sJoined &= ($sJoined = "" ? "" : @CRLF) & $sEntry
		$iCount += 1
	Next
	Local $s = _CCFB_DataLua("kids_" & $sType & "list", __CCFB_Params("urllist", $sJoined, "listtype", $sType, "apply", "", "xhrId", "all", "lp", "kids_" & $sType & "list"))
	If @error Then Return SetError(@error, @extended, 0)
	Local $sCount = __CCFB_JsonGet($s, "listcount")
	If Not @error And Int($sCount) <> $iCount Then Return SetError($CCFB_ERR_FAILED, Int($sCount), __CCFB_Err($CCFB_ERR_FAILED, Int($sCount), "List: box reports " & $sCount & " instead of " & $iCount & " entries", Int($sCount)))
	Return $iCount
EndFunc   ;==>_CCFB_Web_FilterList_Set

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_SetDeviceInternetBlock
; Description ...: Blocks/unblocks internet access of a device via parental control (data.lua page=kidLis).
; Parameters ....: $sDeviceUID - device UID ("landevice...") from _CCFB_Web_GetNetworkDevices, $bBlock - True = block
; Remarks .......: The official alternative by IP address is _CCFB_Hosts_SetInternetAccess (TR-064).
; ===============================================================================================================================
Func _CCFB_Web_SetDeviceInternetBlock($sDeviceUID, $bBlock)
	_CCFB_DataLua("kidLis", __CCFB_Params("toBeBlocked", $sDeviceUID, "blocked", ($bBlock ? "true" : "false"), "apply", ""))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_SetDeviceInternetBlock

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_SetDeviceProfile
; Description ...: Assigns a parental control access profile to a device (data.lua page=edit_device, kisi_profile).
; Parameters ....: $sDeviceUID - "landevice..." , $sProfileUID - e.g. "filtprof1", $sDeviceName - current device name
; ===============================================================================================================================
Func _CCFB_Web_SetDeviceProfile($sDeviceUID, $sProfileUID, $sDeviceName)
	_CCFB_DataLua("edit_device", __CCFB_Params("dev", $sDeviceUID, "dev_name", $sDeviceName, "kisi_profile", $sProfileUID, "apply", "true"))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_SetDeviceProfile

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_GetNetworkDevices
; Description ...: Network device overview of the web interface as JSON (data.lua page=netDev).
; ===============================================================================================================================
Func _CCFB_Web_GetNetworkDevices()
	Local $s = _CCFB_DataLua("netDev", "xhrId=all")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_Web_GetNetworkDevices

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_CleanupNetworkDevices
; Description ...: Removes all unconnected devices from the network list ("Remove" for unused connections).
; ===============================================================================================================================
Func _CCFB_Web_CleanupNetworkDevices()
	_CCFB_DataLua("netDev", "submenu=properties&cleanup=")
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_CleanupNetworkDevices

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_GetOverview
; Description ...: Data of the overview page as JSON (model, connections, devices, telephony ...).
; ===============================================================================================================================
Func _CCFB_Web_GetOverview()
	Local $s = _CCFB_DataLua("overview", "xhrId=first&noMenuRef=1")
	Return SetError(@error, @extended, $s)
EndFunc   ;==>_CCFB_Web_GetOverview

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_SetLED
; Description ...: Switches the LEDs on/off and optionally sets the brightness (1..3).
; Remarks .......: Parameters differ depending on model/FRITZ!OS; the known variants are sent.
; ===============================================================================================================================
Func _CCFB_Web_SetLED($bOn, $iBrightness = Default)
	Local $iState = __CCFB_Bool($bOn) ? 0 : 2
	Local $s = _CCFB_DataLua("led")
	If @error Then Return SetError(@error, @extended, 0)
	If $iBrightness = Default Then
		$iBrightness = Int(__CCFB_JsonGet($s, "dimValue"))
		If $iBrightness < 1 Or $iBrightness > 3 Then $iBrightness = 3
	EndIf
	_CCFB_DataLua("led", __CCFB_Params("led_brightness", $iBrightness, "dimValue", $iBrightness, "led_display", $iState, "ledDisplay", $iState, "apply", ""))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_SetLED

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_GetCPUTemperature
; Description ...: Latest CPU temperatures in °C (query.lua cpu:status/StatTemperature). Returns a 1D array, newest value first.
; ===============================================================================================================================
Func _CCFB_Web_GetCPUTemperature()
	Local $aOut[0]
	Local $s = _CCFB_QueryLua("CPUTEMP=cpu:status/StatTemperature")
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $sVal = __CCFB_JsonGet($s, "CPUTEMP")
	If @error Or $sVal = "" Then Return SetError($CCFB_ERR_PARSE, 0, __CCFB_Err($CCFB_ERR_PARSE, 0, "CPU temperature not available", $aOut))
	Return StringSplit($sVal, ",", $STR_NOCOUNT)
EndFunc   ;==>_CCFB_Web_GetCPUTemperature

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_ClearEventLog
; Description ...: Clears the event log of the box (data.lua page=log, del=1).
; ===============================================================================================================================
Func _CCFB_Web_ClearEventLog()
	_CCFB_DataLua("log", "xhrId=del&del=1&useajax=1&no_sidrenew=")
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_ClearEventLog

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_VPN_GetList
; Description ...: VPN connections (IPSec/WireGuard) via /api/v0/generic/vpn (FRITZ!OS 7.5x or newer).
; Return values .: 2D array, row 0 = column names: UID|Name|Activated|Connected|RemoteAddress  (raw data: _CCFB_GetLastResponse)
; ===============================================================================================================================
Func _CCFB_VPN_GetList()
	Local $aOut[1][5] = [["UID", "Name", "Activated", "Connected", "RemoteAddress"]]
	Local $s = _CCFB_ApiRequest("GET", "/generic/vpn")
	If @error Then Return SetError(@error, @extended, $aOut)
	Local $aObj = StringRegExp($s, '\{[^{}]*"UID"\s*:[^{}]*\}', $STR_REGEXPARRAYGLOBALMATCH)
	If @error Then Return $aOut
	ReDim $aOut[UBound($aObj) + 1][5]
	For $i = 0 To UBound($aObj) - 1
		$aOut[$i + 1][0] = __CCFB_JsonGet($aObj[$i], "UID")
		$aOut[$i + 1][1] = __CCFB_JsonGet($aObj[$i], "name")
		$aOut[$i + 1][2] = __CCFB_JsonGet($aObj[$i], "activated")
		$aOut[$i + 1][3] = __CCFB_JsonGet($aObj[$i], "connected")
		$aOut[$i + 1][4] = __CCFB_JsonGet($aObj[$i], "remoteAddress")
	Next
	Return $aOut
EndFunc   ;==>_CCFB_VPN_GetList

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_VPN_SetActive
; Description ...: Enables/disables a VPN connection by name or UID (PUT /api/v0/generic/vpn/connection/<UID>).
; ===============================================================================================================================
Func _CCFB_VPN_SetActive($sNameOrUID, $bActive)
	Local $aList = _CCFB_VPN_GetList()
	If @error Then Return SetError(@error, @extended, 0)
	Local $sUID = ""
	For $i = 1 To UBound($aList) - 1
		If $aList[$i][0] = $sNameOrUID Or $aList[$i][1] = $sNameOrUID Then
			$sUID = $aList[$i][0]
			ExitLoop
		EndIf
	Next
	If $sUID = "" Then Return SetError($CCFB_ERR_NOTFOUND, 0, __CCFB_Err($CCFB_ERR_NOTFOUND, 0, "VPN connection '" & $sNameOrUID & "' not found", 0))
	_CCFB_ApiRequest("PUT", "/generic/vpn/connection/" & _CCFB_UrlEncode($sUID), '{"activated":"' & __CCFB_Bool($bActive) & '"}')
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_VPN_SetActive

#EndRegion Web interface functions (data.lua, unofficial)

#Region firmwarecfg (backup, phonebook import, announcements)

; Build a multipart body. $aFields: 2D [Name][Value][FileName][Content-Type]; value may be binary.
Func __CCFB_Multipart($aFields, ByRef $sBoundary)
	$sBoundary = "----CCFBToolsUDF" & Hex(Random(0, 0x7FFFFFFF, 1), 8) & Hex(Random(0, 0x7FFFFFFF, 1), 8)
	Local $bBody = Binary("")
	For $i = 0 To UBound($aFields) - 1
		Local $sPart = "--" & $sBoundary & @CRLF & 'Content-Disposition: form-data; name="' & $aFields[$i][0] & '"'
		If UBound($aFields, 2) > 2 And $aFields[$i][2] <> "" Then
			$sPart &= '; filename="' & $aFields[$i][2] & '"' & @CRLF & "Content-Type: " & (UBound($aFields, 2) > 3 And $aFields[$i][3] <> "" ? $aFields[$i][3] : "application/octet-stream")
		EndIf
		$sPart &= @CRLF & @CRLF
		Local $bValue = IsBinary($aFields[$i][1]) ? $aFields[$i][1] : StringToBinary(String($aFields[$i][1]), $SB_UTF8)
		$bBody = Binary($bBody) & StringToBinary($sPart, $SB_UTF8) & Binary($bValue) & StringToBinary(@CRLF, $SB_UTF8)
	Next
	$bBody = Binary($bBody) & StringToBinary("--" & $sBoundary & "--" & @CRLF, $SB_UTF8)
	Return $bBody
EndFunc   ;==>__CCFB_Multipart

; POST multipart/form-data to /cgi-bin/firmwarecfg (sid is inserted as first field), returns binary
Func __CCFB_FirmwareCfg($aFields)
	If __CCFB_EnsureSID() = 0 Then Return SetError(@error, @extended, Binary(""))
	Local $aAll[UBound($aFields) + 1][4]
	$aAll[0][0] = "sid"
	$aAll[0][1] = __CCFB_S($__CCFB_S_SID)
	For $i = 0 To UBound($aFields) - 1
		For $j = 0 To UBound($aFields, 2) - 1
			$aAll[$i + 1][$j] = $aFields[$i][$j]
		Next
	Next
	Local $sBoundary = ""
	Local $bBody = __CCFB_Multipart($aAll, $sBoundary)
	Local $iOldTimeout = __CCFB_S($__CCFB_S_TIMEOUT)
	If $iOldTimeout < 120000 Then __CCFB_SSet($__CCFB_S_TIMEOUT, 120000)
	Local $bResp = __CCFB_HttpRaw("POST", __CCFB_WebBase() & "/cgi-bin/firmwarecfg", $bBody, "Content-Type: multipart/form-data; boundary=" & $sBoundary)
	Local $iErr = @error
	__CCFB_SSet($__CCFB_S_TIMEOUT, $iOldTimeout)
	If $iErr Then Return SetError($CCFB_ERR_HTTP, $__g_iCCFB_LastStatus, Binary(""))
	$__g_sCCFB_LastResponse = BinaryToString($bResp, $SB_UTF8)
	Return SetError(0, $__g_iCCFB_LastStatus, $bResp)
EndFunc   ;==>__CCFB_FirmwareCfg

Func __CCFB_ReadFile($sFile)
	Local $hFile = FileOpen($sFile, $FO_READ + $FO_BINARY)
	If $hFile = -1 Then Return SetError(1, 0, Binary(""))
	Local $bData = FileRead($hFile)
	FileClose($hFile)
	Return $bData
EndFunc   ;==>__CCFB_ReadFile

Func __CCFB_FileName($sPath)
	Return StringRegExpReplace($sPath, "^.*[\\/]", "")
EndFunc   ;==>__CCFB_FileName

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_ExportConfig
; Description ...: Saves the settings of the box (like System > Backup) to a file.
; Parameters ....: $sPassword - password for the backup file (required, needed for restoring)
;                  $sSaveAs   - target file, e.g. "C:\Backup\FRITZ.Box_7590.export"
; Return values .: 1 = OK, 0 = error
; Remarks .......: If two-factor confirmation is enabled, the box may additionally require a confirmation on the device.
; ===============================================================================================================================
Func _CCFB_Web_ExportConfig($sPassword, $sSaveAs)
	If $sPassword = "" Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "ExportConfig: specify a password for the backup file", 0))
	Local $aF[2][4] = [["ImportExportPassword", $sPassword, "", ""], ["ConfigExport", "", "", ""]]
	Local $bData = __CCFB_FirmwareCfg($aF)
	If @error Then Return SetError(@error, @extended, 0)
	If BinaryToString(BinaryMid($bData, 1, 4)) <> "****" Then Return SetError($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, "ExportConfig: box did not return a backup file (check rights/2FA)", 0))
	Local $hFile = FileOpen($sSaveAs, $FO_OVERWRITE + $FO_BINARY + $FO_CREATEPATH)
	If $hFile = -1 Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "File not writable: " & $sSaveAs, 0))
	FileWrite($hFile, $bData)
	FileClose($hFile)
	Return 1
EndFunc   ;==>_CCFB_Web_ExportConfig

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_PhonebookUpload
; Description ...: Restores a phonebook from an XML file (overwrites the existing one!).
; Parameters ....: $iID - phonebook ID, $sXmlFile - XML in FRITZ!Box format (e.g. from _CCFB_Phonebook_Download)
; ===============================================================================================================================
Func _CCFB_Web_PhonebookUpload($iID, $sXmlFile)
	Local $bFile = __CCFB_ReadFile($sXmlFile)
	If @error Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "File not readable: " & $sXmlFile, 0))
	Local $aF[2][4] = [["PhonebookId", $iID, "", ""], ["PhonebookImportFile", $bFile, __CCFB_FileName($sXmlFile), "text/xml"]]
	__CCFB_FirmwareCfg($aF)
	If @error Then Return SetError(@error, @extended, 0)
	Local $sResp = $__g_sCCFB_LastResponse
	If StringInStr($sResp, "wiederhergestellt") Or StringInStr($sResp, "restored") Then Return 1
	; "Fehler" / "erfolgreich" are German texts of the box response and must stay untranslated
	If StringInStr($sResp, "Fehler") Or StringInStr($sResp, "error") Then Return SetError($CCFB_ERR_FAILED, 0, __CCFB_Err($CCFB_ERR_FAILED, 0, "PhonebookUpload: box reports an error", 0))
	Return SetError($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, "PhonebookUpload: unknown response", 0))
EndFunc   ;==>_CCFB_Web_PhonebookUpload

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_TAMUploadAnnouncement
; Description ...: Uploads a custom announcement for an answering machine.
; Parameters ....: $sAudioFile - audio file (wav, mp3, ...), $iTAM - 0..4, $iType - 0 = greeting, 1 = final announcement
; ===============================================================================================================================
Func _CCFB_Web_TAMUploadAnnouncement($sAudioFile, $iTAM = 0, $iType = 0)
	If $iTAM < 0 Or $iTAM > 4 Or ($iType <> 0 And $iType <> 1) Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "TAMUpload: invalid parameters", 0))
	Local $bFile = __CCFB_ReadFile($sAudioFile)
	If @error Then Return SetError($CCFB_ERR_FILE, 0, __CCFB_Err($CCFB_ERR_FILE, 0, "File not readable: " & $sAudioFile, 0))
	Local $aF[3][4] = [["TAMIndex", $iTAM, "", ""], ["TAMAnnounceType", $iType, "", ""], ["TAMAnnounceFile", $bFile, __CCFB_FileName($sAudioFile), "application/octet-stream"]]
	__CCFB_FirmwareCfg($aF)
	If @error Then Return SetError(@error, @extended, 0)
	Local $sResp = $__g_sCCFB_LastResponse
	If StringInStr($sResp, "erfolgreich") Or StringInStr($sResp, "success") Then Return 1
	Return SetError($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, __CCFB_Err($CCFB_ERR_FAILED, $__g_iCCFB_LastStatus, "TAMUpload: box did not accept the announcement", 0))
EndFunc   ;==>_CCFB_Web_TAMUploadAnnouncement

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_Web_TAMSetDefaultAnnouncement
; Description ...: Resets the greeting ("begin") or final announcement ("end") of an answering machine to the default announcement.
; ===============================================================================================================================
Func _CCFB_Web_TAMSetDefaultAnnouncement($iTAM = 0, $sWhich = "begin")
	If $sWhich <> "begin" And $sWhich <> "end" Then Return SetError($CCFB_ERR_PARAM, 0, __CCFB_Err($CCFB_ERR_PARAM, 0, "TAMSetDefault: begin or end", 0))
	_CCFB_WebRequest("/data.lua", __CCFB_Params("xhr", "1", "lang", "de", "no_sidrenew", "", "msgtype", "standard", "apply", "1", "is_canceled", "0", _
			"TamNr", $iTAM, "which", $sWhich, "oldpage", "/fon_devices/tam_upload.lua"))
	If @error Then Return SetError(@error, @extended, 0)
	Return 1
EndFunc   ;==>_CCFB_Web_TAMSetDefaultAnnouncement

#EndRegion firmwarecfg (backup, phonebook import, announcements)

#Region Call monitor (TCP 1012)

Global $__g_sCCFB_CMBuffer = ""

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallMonitor_Enable
; Description ...: Switches the call monitor of the box on (#96*5*) or off (#96*4*) via dial code - using click to dial.
; ===============================================================================================================================
Func _CCFB_CallMonitor_Enable($bEnable = True)
	Local $iRet = _CCFB_Dial($bEnable ? "#96*5*" : "#96*4*")
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_CallMonitor_Enable

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallMonitor_Open
; Description ...: Connects to the call monitor of the box (TCP port 1012, enable once beforehand with #96*5*).
; Return values .: Socket (>0), -1 on error
; ===============================================================================================================================
Func _CCFB_CallMonitor_Open($iPort = 1012)
	If Not __CCFB_ValidHandle($__g_iCCFB_Cur) Then Return SetError($CCFB_ERR_NOSESSION, 0, -1)
	TCPStartup()
	Local $sIP = __CCFB_S($__CCFB_S_HOST)
	If Not StringRegExp($sIP, "^\d+\.\d+\.\d+\.\d+$") Then $sIP = TCPNameToIP($sIP)
	If $sIP = "" Then Return SetError($CCFB_ERR_HTTP, 0, __CCFB_Err($CCFB_ERR_HTTP, 0, "Call monitor: host cannot be resolved", -1))
	Local $iSock = TCPConnect($sIP, $iPort)
	If @error Or $iSock <= 0 Then Return SetError($CCFB_ERR_HTTP, @error, __CCFB_Err($CCFB_ERR_HTTP, @error, "Call monitor: connection to " & $sIP & ":" & $iPort & " failed (enable with #96*5*)", -1))
	$__g_sCCFB_CMBuffer = ""
	Return $iSock
EndFunc   ;==>_CCFB_CallMonitor_Open

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallMonitor_Read
; Description ...: Reads new events (non-blocking). Call regularly in the main loop.
; Return values .: 2D array (0 rows = nothing new), columns:
;                  [0] date/time, [1] type (RING, CALL, CONNECT, DISCONNECT), [2] connection ID, then per type:
;                  RING:       [3] caller, [4] called own number, [5] line (e.g. SIP0)
;                  CALL:       [3] extension, [4] own number, [5] destination, [6] line
;                  CONNECT:    [3] extension, [4] number
;                  DISCONNECT: [3] duration in seconds
;                  On connection loss: @error = $CCFB_ERR_HTTP
; ===============================================================================================================================
Func _CCFB_CallMonitor_Read($iSocket)
	Local $aOut[0][8]
	Local $bData = TCPRecv($iSocket, 4096, 1)
	If @error Then Return SetError($CCFB_ERR_HTTP, @error, $aOut)
	If BinaryLen($bData) > 0 Then $__g_sCCFB_CMBuffer &= BinaryToString($bData, $SB_UTF8)
	If Not StringInStr($__g_sCCFB_CMBuffer, @LF) Then Return $aOut
	Local $iLast = StringInStr($__g_sCCFB_CMBuffer, @LF, $STR_CASESENSE, -1)
	Local $sLines = StringLeft($__g_sCCFB_CMBuffer, $iLast)
	$__g_sCCFB_CMBuffer = StringMid($__g_sCCFB_CMBuffer, $iLast + 1)
	Local $aLines = StringSplit(StringStripCR($sLines), @LF, $STR_NOCOUNT)
	For $i = 0 To UBound($aLines) - 1
		If StringStripWS($aLines[$i], 3) = "" Then ContinueLoop
		Local $aF = StringSplit($aLines[$i], ";", $STR_NOCOUNT)
		ReDim $aOut[UBound($aOut) + 1][8]
		For $j = 0 To 7
			If $j < UBound($aF) Then $aOut[UBound($aOut) - 1][$j] = $aF[$j]
		Next
	Next
	Return $aOut
EndFunc   ;==>_CCFB_CallMonitor_Read

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_CallMonitor_Close
; Description ...: Closes the call monitor connection.
; ===============================================================================================================================
Func _CCFB_CallMonitor_Close($iSocket)
	TCPCloseSocket($iSocket)
	$__g_sCCFB_CMBuffer = ""
	Return 1
EndFunc   ;==>_CCFB_CallMonitor_Close

; #FUNCTION# ====================================================================================================================
; Name ..........: _CCFB_SetDateTimeByDial
; Description ...: Sets the clock of the box to the PC time via dial code (#83*hhmmDDMMYYYY*...). Only useful without NTP sync.
; ===============================================================================================================================
Func _CCFB_SetDateTimeByDial()
	Local $iRet = _CCFB_Dial("#83*" & @HOUR & @MIN & @MDAY & @MON & @YEAR & "*#91**")
	Return SetError(@error, @extended, $iRet)
EndFunc   ;==>_CCFB_SetDateTimeByDial

#EndRegion Call monitor (TCP 1012)
