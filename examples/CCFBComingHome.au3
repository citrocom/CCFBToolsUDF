#Region ;**** Directives created by AutoIt3Wrapper_GUI ****
#AutoIt3Wrapper_UseUpx=n
#AutoIt3Wrapper_Res_Fileversion=1.0.0.0
#AutoIt3Wrapper_Res_ProductVersion=1.0.0.0
#AutoIt3Wrapper_Res_Description=CCFBComingHome - Coming home / leaving scenes with FRITZ! smart home and Wake on LAN
#AutoIt3Wrapper_Res_ProductName=CCFBComingHome
#AutoIt3Wrapper_Res_CompanyName=CITRO Computer
#AutoIt3Wrapper_Res_LegalCopyright=(c) 2026 Markus Debus, CITRO Computer
#AutoIt3Wrapper_Res_Language=1033
#EndRegion ;**** Directives created by AutoIt3Wrapper_GUI ****
; Note on the version directives: always increase Res_ProductVersion together with Res_Fileversion.
; With #AutoIt3Wrapper_Res_Fileversion_AutoIncrement=y only the file version is increased automatically - the product version
; then falls behind and has to be updated by hand.

; SPDX-License-Identifier: GPL-3.0-or-later
; ===============================================================================================================================
; CCFBComingHome - one click before leaving the office: at home the radiators heat up, the lamp switches on and the PC boots.
;                  And the reverse when leaving the house. Combines AHA smart home, Wake on LAN and the guest WLAN.
;                  Works from outside too if the INI points to the MyFRITZ! address (https=1, webport=<MyFRITZ! port>;
;                  TR-064 from the internet additionally needs tr064tls=1 and remote access via TR-064 enabled in the box).
;
; Usage .........: CCFBComingHome.exe home     coming home
;                  CCFBComingHome.exe leave    leaving
; INI [ComingHome]
;   heating=AIN1,AIN2      radiator controllers: "home" = comfort temperature, "leave" = economy temperature
;   boost=20               "home": additionally boost the radiators for n minutes (0 = no boost)
;   switches=AIN3,AIN4     plugs/lamps: "home" = on, "leave" = off
;   wol=AA:BB:CC:DD:EE:FF  "home": wake these PCs (comma separated)
;   guestwlan=0            1 = "leave" also switches the guest WLAN off
; Requirements ..: user with the rights "Smart Home" and "FRITZ!Box settings".
; Exit code .....: 0 = everything OK, otherwise number of failed actions
; ===============================================================================================================================

#include <TrayConstants.au3>
#include "_CCFBExampleCommon.au3"

Global $g_sMode = ($CmdLine[0] >= 1) ? StringLower($CmdLine[1]) : ""
If $g_sMode <> "home" And $g_sMode <> "leave" Then
	MsgBox(64, "CCFBComingHome", "Usage: CCFBComingHome.exe home | leave", 30)
	Exit 1
EndIf
If Not _Example_Open() Then Exit -1

Global $g_iFailed = 0, $g_sReport = ""
Global $g_aHeating = List("heating"), $g_aSwitches = List("switches"), $g_aWOL = List("wol")
Global $g_iBoost = Int(_Example_Setting("ComingHome", "boost", 0))

If $g_sMode = "home" Then
	ComingHome()
Else
	Leaving()
EndIf
_CCFB_Close()

TrayTip(($g_sMode = "home") ? "Welcome home!" : "Bye - everything switched off", _
		(($g_sReport = "") ? "Nothing configured in [ComingHome]" : $g_sReport), 10, ($g_iFailed > 0) ? $TIP_ICONEXCLAMATION : $TIP_ICONASTERISK)
Sleep(5000)
Exit $g_iFailed

Func ComingHome()
	For $i = 0 To UBound($g_aHeating) - 1
		Local $vComfort = _CCFB_AHA_GetHkrComfort($g_aHeating[$i])
		If @error Then
			Check(False, "Radiator " & $g_aHeating[$i] & ": comfort temperature not readable")
			ContinueLoop
		EndIf
		Check(_CCFB_AHA_SetHkrTemperature($g_aHeating[$i], $vComfort), "Radiator " & $g_aHeating[$i] & " -> " & $vComfort & " °C")
		If $g_iBoost > 0 Then Check(_CCFB_AHA_SetHkrBoost($g_aHeating[$i], $g_iBoost * 60) > 0, "Boost " & $g_iBoost & " min")
	Next
	For $i = 0 To UBound($g_aSwitches) - 1
		Check(_CCFB_AHA_SetSimpleOnOff($g_aSwitches[$i], 1), "On: " & $g_aSwitches[$i])
	Next
	For $i = 0 To UBound($g_aWOL) - 1
		Check(_CCFB_WakeOnLAN($g_aWOL[$i]), "Wake on LAN: " & $g_aWOL[$i])
	Next
EndFunc   ;==>ComingHome

Func Leaving()
	For $i = 0 To UBound($g_aHeating) - 1
		_CCFB_AHA_SetHkrBoost($g_aHeating[$i], 0)   ; end a running boost (no error if none is active)
		Local $vEco = _CCFB_AHA_GetHkrEco($g_aHeating[$i])
		If @error Then
			Check(False, "Radiator " & $g_aHeating[$i] & ": economy temperature not readable")
			ContinueLoop
		EndIf
		Check(_CCFB_AHA_SetHkrTemperature($g_aHeating[$i], $vEco), "Radiator " & $g_aHeating[$i] & " -> " & $vEco & " °C")
	Next
	For $i = 0 To UBound($g_aSwitches) - 1
		Check(_CCFB_AHA_SetSimpleOnOff($g_aSwitches[$i], 0), "Off: " & $g_aSwitches[$i])
	Next
	If _Example_Setting("ComingHome", "guestwlan", "0") = "1" Then Check(_CCFB_GuestWLAN_SetEnable(False), "Guest WLAN off")
EndFunc   ;==>Leaving

Func List($sKey)
	Local $s = StringStripWS(_Example_Setting("ComingHome", $sKey, ""), 3)
	If $s = "" Then
		Local $aEmpty[0]
		Return $aEmpty
	EndIf
	Local $a = StringSplit($s, ",", 2)
	For $i = 0 To UBound($a) - 1
		$a[$i] = StringStripWS($a[$i], 3)
	Next
	Return $a
EndFunc   ;==>List

Func Check($bResult, $sText)
	If $bResult Then
		$g_sReport &= "OK  " & $sText & @CRLF
		_CCFB_Log($sText)
	Else
		$g_iFailed += 1
		$g_sReport &= "ERROR  " & $sText & @CRLF
		_CCFB_Log($sText & ": " & _CCFB_GetLastError(), $CCFB_LOG_ERROR)
	EndIf
EndFunc   ;==>Check
