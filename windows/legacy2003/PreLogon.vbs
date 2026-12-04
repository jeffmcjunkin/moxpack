Option Explicit
' CD1's Explorer/CD2CHAIN one-shot prompt is separate from R2 installation.
' Suppress that interactive launcher; Bootstrap still installs and audits R2.
Dim shell, failure
If WScript.Arguments.Count <> 0 Then WScript.Quit 2
Set shell = CreateObject("WScript.Shell")
On Error Resume Next
PrepareR2Chain shell, shell.ExpandEnvironmentStrings("%PROCESSOR_ARCHITECTURE%")
failure = Err.Number
If failure <> 0 Then WScript.StdErr.WriteLine "Moxpack NT5 pre-logon: " & Err.Description
On Error GoTo 0
If failure <> 0 Then WScript.Quit 1
WScript.Quit 0

Sub PrepareR2Chain(targetShell, architecture)
    Dim path, value
    ' System32 cscript and this guard avoid the WOW64 registry view on NT5.
    If UCase(architecture) <> "AMD64" Then Err.Raise vbObjectError+240, , "Native AMD64 script host is required"
    path = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup\cd2chain"
    targetShell.RegWrite path, 0, "REG_DWORD"
    value = targetShell.RegRead(path)
    ' WSH maps only REG_DWORD to an integer; strings and binary/multi arrays
    ' remain distinct. Avoid depending on WMI during the CMDLINES setup phase.
    If VarType(value) <> vbInteger And VarType(value) <> vbLong Then Err.Raise vbObjectError+242, , "R2 continuation marker is not REG_DWORD"
    If value <> 0 Then Err.Raise vbObjectError+245, , "R2 continuation marker differs"
End Sub
