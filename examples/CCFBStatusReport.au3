#Region ;**** Directives created by AutoIt3Wrapper_GUI ****
#AutoIt3Wrapper_UseUpx=n
#AutoIt3Wrapper_Res_Fileversion=1.0.0.0
#AutoIt3Wrapper_Res_ProductVersion=1.0.0.0
#AutoIt3Wrapper_Res_Description=CCFBStatusReport - HTML status report of one or more FRITZ!Boxes
#AutoIt3Wrapper_Res_ProductName=CCFBStatusReport
#AutoIt3Wrapper_Res_CompanyName=CITRO Computer
#AutoIt3Wrapper_Res_LegalCopyright=(c) 2026 Markus Debus, CITRO Computer
#AutoIt3Wrapper_Res_Language=1033
#EndRegion ;**** Directives created by AutoIt3Wrapper_GUI ****
; Note on the version directives: always increase Res_ProductVersion together with Res_Fileversion.
; With #AutoIt3Wrapper_Res_Fileversion_AutoIncrement=y only the file version is increased automatically - the product version
; then falls behind and has to be updated by hand.

; SPDX-License-Identifier: GPL-3.0-or-later
; ===============================================================================================================================
; CCFBStatusReport - collects the most important values of every box in the INI on one HTML page: model, firmware and
;                    available update, uptime, internet connection, DSL rates, WLAN, active devices, new voice messages,
;                    missed calls and CPU temperature. Items that need attention are marked in color.
;
; Usage .........: CCFBStatusReport.exe [section] [/noopen]    (without section: all boxes of the INI)
; Result ........: CCFBStatusReport.html next to the script (opened in the browser unless /noopen is given)
; Remarks .......: Values that a box does not provide (e.g. DSL values for cable/fiber) are shown as "-".
;                  The CPU temperature uses the web interface (unofficial).
; ===============================================================================================================================

#include "_CCFBExampleCommon.au3"

Global Const $REPORT = @ScriptDir & "\CCFBStatusReport.html"
Global $g_sOnly = "", $g_bOpen = True
For $i = 1 To $CmdLine[0]
	If $CmdLine[$i] = "/noopen" Then
		$g_bOpen = False
	Else
		$g_sOnly = $CmdLine[$i]
	EndIf
Next

_CCFB_SetLog($CCFB_LOG_INFO, Not @Compiled, @ScriptDir & "\CCFBStatusReport.log")
Global $g_sIni = _Example_IniPath()
If $g_sIni = "" Then
	MsgBox(48, "CCFBStatusReport", "No CCFBTools.ini found.", 30)
	Exit -1
EndIf

Global $g_sHtml = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>FRITZ!Box status</title><style>' & _
		'body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}h1{font-size:22px}h2{font-size:18px;margin-top:28px}' & _
		'table{border-collapse:collapse;min-width:520px}td{padding:5px 10px;border-bottom:1px solid #ddd;vertical-align:top}' & _
		'td:first-child{color:#666;width:200px}.ok{color:#1a7f37}.warn{color:#b35900;font-weight:bold}.bad{color:#c00;font-weight:bold}' & _
		'.small{color:#888;font-size:12px}</style></head><body><h1>FRITZ!Box status</h1><div class="small">' & _
		@YEAR & "-" & @MON & "-" & @MDAY & " " & @HOUR & ":" & @MIN & '</div>'

Global $g_aSections = IniReadSectionNames($g_sIni)
For $i = 1 To $g_aSections[0]
	If $g_sOnly <> "" And $g_aSections[$i] <> $g_sOnly Then ContinueLoop
	If IniRead($g_sIni, $g_aSections[$i], "host", "") = "" And IniRead($g_sIni, $g_aSections[$i], "localfritzbox_ip_or_name", "") = "" Then ContinueLoop
	ReportBox($g_aSections[$i])
Next
$g_sHtml &= "</body></html>"

Global $g_hFile = FileOpen($REPORT, 2 + 256) ; overwrite, UTF-8 without BOM
FileWrite($g_hFile, $g_sHtml)
FileClose($g_hFile)
_CCFB_Log("Report written: " & $REPORT)
If $g_bOpen Then ShellExecute($REPORT)

Func ReportBox($sSection)
	Local $hBox = _CCFB_OpenFromIni($g_sIni, $sSection)
	If @error Then
		$g_sHtml &= "<h2>" & H($sSection) & "</h2><p class='bad'>" & H(_CCFB_GetLastError()) & "</p>"
		Return
	EndIf
	If Not _CCFB_BoxReady() Then
		$g_sHtml &= "<h2>" & H($sSection) & "</h2><p class='bad'>Box not reachable</p>"
		_CCFB_Close($hBox)
		Return
	EndIf

	Local $aInfo = _CCFB_GetDeviceInfo()
	If @error Then
		$g_sHtml &= "<h2>" & H($sSection) & "</h2><p class='bad'>" & H(_CCFB_GetLastError()) & "</p>"
		_CCFB_Close($hBox)
		Return
	EndIf
	$g_sHtml &= "<h2>" & H($sSection & ": " & _CCFB_GetValue($aInfo, "NewModelName", "?")) & "</h2><table>"

	; --- system ---
	Row("Firmware", _CCFB_GetValue($aInfo, "NewSoftwareVersion", "-"))
	Local $aFw = _CCFB_FirmwareGetInfo()
	If Not @error Then
		If _CCFB_GetValue($aFw, "NewUpgradeAvailable") = "1" Then
			Row("Update", "available: " & _CCFB_GetValue($aFw, "NewX_AVM-DE_Version"), "warn")
		Else
			Row("Update", "up to date", "ok")
		EndIf
	EndIf
	Local $iUp = Int(_CCFB_GetValue($aInfo, "NewUpTime", 0))
	Row("Uptime", StringFormat("%d days %d h", Int($iUp / 86400), Mod(Int($iUp / 3600), 24)))
	Local $aTemp = _CCFB_Web_GetCPUTemperature()
	If Not @error And UBound($aTemp) > 0 Then Row("CPU temperature", $aTemp[0] & " °C", (Int($aTemp[0]) >= 85) ? "warn" : "")

	; --- internet ---
	Local $bOnline = _CCFB_IsInternetConnected()
	Row("Internet", $bOnline ? "connected" : "NOT connected", $bOnline ? "ok" : "bad")
	If $bOnline Then Row("External IP", _CCFB_GetExternalIP())
	Local $aDSL = _CCFB_GetDSLInfo()
	If Not @error Then Row("DSL", Round(_CCFB_GetValue($aDSL, "NewDownstreamCurrRate", 0) / 1000, 1) & " / " & _
			Round(_CCFB_GetValue($aDSL, "NewUpstreamCurrRate", 0) / 1000, 1) & " Mbit/s (down / up), noise margin " & _
			Round(Number(_CCFB_GetValue($aDSL, "NewDownstreamNoiseMargin", 0)) / 10, 1) & " dB")

	; --- WLAN ---
	Local $iGuest = _CCFB_WLAN_GetGuestIndex()
	For $w = 1 To _CCFB_WLAN_GetCount()
		Local $aW = _CCFB_WLAN_GetInfo($w)
		If @error Then ContinueLoop
		Local $bOn = (_CCFB_GetValue($aW, "NewEnable") = "1")
		Row("WLAN " & $w & (($w = $iGuest) ? " (guest)" : ""), _CCFB_GetValue($aW, "NewSSID") & " - " & ($bOn ? "on" : "off"), _
				($w = $iGuest And $bOn) ? "warn" : "")
	Next

	; --- home network ---
	Local $aHosts = _CCFB_Hosts_GetList(True)
	If IsArray($aHosts) Then Row("Active devices", UBound($aHosts) - 1)

	; --- telephony ---
	Local $aTAMs = _CCFB_TAM_GetList(), $iNew = 0
	For $t = 1 To UBound($aTAMs) - 1
		If $aTAMs[$t][2] <> "1" Then ContinueLoop ; switched off
		Local $aMsg = _CCFB_TAM_GetMessages($aTAMs[$t][0])
		Local $iColNew = _Example_Col($aMsg, "New")
		For $m = 1 To UBound($aMsg) - 1
			If $iColNew >= 0 And $aMsg[$m][$iColNew] = "1" Then $iNew += 1
		Next
	Next
	If UBound($aTAMs) > 1 Then Row("New voice messages", $iNew, ($iNew > 0) ? "warn" : "ok")
	Local $aCalls = _CCFB_CallList_GetArray(7)
	If Not @error Then
		Local $sMissed = "", $iMissed = 0
		For $c = 1 To UBound($aCalls) - 1
			If $aCalls[$c][1] <> "2" Then ContinueLoop ; type 2 = missed
			$iMissed += 1
			If $iMissed <= 5 Then $sMissed &= "<br><span class='small'>" & H($aCalls[$c][10] & "  " & $aCalls[$c][2] & "  " & $aCalls[$c][6]) & "</span>"
		Next
		$g_sHtml &= "<tr><td>Missed calls (7 days)</td><td" & (($iMissed > 0) ? " class='warn'" : "") & ">" & $iMissed & "</td></tr>"
		If $sMissed <> "" Then $g_sHtml &= "<tr><td></td><td>" & $sMissed & "</td></tr>"
	EndIf
	$g_sHtml &= "</table>"
	_CCFB_Close($hBox)
EndFunc   ;==>ReportBox

Func Row($sLabel, $sValue, $sClass = "")
	$g_sHtml &= "<tr><td>" & H($sLabel) & "</td><td" & (($sClass <> "") ? " class='" & $sClass & "'" : "") & ">" & H($sValue) & "</td></tr>"
EndFunc   ;==>Row

Func H($s)
	Return StringReplace(StringReplace(StringReplace(String($s), "&", "&amp;"), "<", "&lt;"), ">", "&gt;")
EndFunc   ;==>H
