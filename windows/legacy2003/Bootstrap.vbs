Option Explicit
' NT5-only bootstrap. Host acceptance and clone validation remain separate gates.
Dim fso, shell, wmi, root, config, state, action, lockPath, lockFile, lastReceiptText, lastReceiptStage, helper, nativeHashVerified, manifestDigest
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
Set wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
root = "C:\Moxpack"
lockPath = root & "\private\operation.lock"
Set config = ReadIni(root & "\bootstrap.ini")
If Not fso.FolderExists(root & "\private") Then fso.CreateFolder(root & "\private")
Set state = CreateObject("Scripting.Dictionary")
If fso.FileExists(root & "\private\state.ini") Then Set state = ReadIni(root & "\private\state.ini")
action = "resume"
If WScript.Arguments.Count <> 1 Then Fail "Exactly one action is required"
action = LCase(WScript.Arguments(0))
If action <> "bootstrap" And action <> "resume" And action <> "patch" And action <> "inventory" And action <> "status" And action <> "windows-update" And action <> "reboot" And action <> "seal" Then Fail "Unsupported action"
Set helper = fso.OpenTextFile(root & "\WindowsUpdate.vbs",1,False)
ExecuteGlobal helper.ReadAll : helper.Close
If action = "inventory" Then Inventory : WScript.Quit 0
If action = "status" Then Readiness : WScript.Quit 0
If fso.FileExists(lockPath) Then Fail "An earlier operation lock remains; installation will not be replayed"
Set lockFile = fso.CreateTextFile(lockPath, False, False)
lockFile.WriteLine action : lockFile.Close
If action = "bootstrap" Then Bootstrap
If action = "resume" Then ResumeBoot
If action = "patch" Then PatchNext
If action = "windows-update" Then WindowsUpdate
If action = "reboot" Then
    If Value(state,"state.stage","") <> "ready" Then Fail "Guest is not ready for an audit reboot"
    Receipt "audit-reboot", ",""passed"":true,""reboot_required"":true"
    NormalReboot "audit-reboot"
End If
If action = "seal" Then Seal
If fso.FileExists(lockPath) Then fso.DeleteFile lockPath, True
If Len(lastReceiptText) > 0 Then EmitReceipt False
WScript.Quit 0

Function ReadIni(path)
    Dim result, stream, line, section, equals, key
    Set result = CreateObject("Scripting.Dictionary")
    Set stream = fso.OpenTextFile(path, 1, False)
    section = ""
    Do Until stream.AtEndOfStream
        line = Trim(stream.ReadLine)
        If Len(line) > 0 Then
            If Left(line, 1) = "[" And Right(line, 1) = "]" Then
                section = Mid(line, 2, Len(line)-2)
            Else
                equals = InStr(line, "=")
                If equals < 2 Or section = "" Then Err.Raise 5, , "Invalid INI structure"
                key = section & "." & Left(line, equals-1)
                If result.Exists(key) Then Err.Raise 5, , "Duplicate INI field"
                result.Add key, Mid(line, equals+1)
            End If
        End If
    Loop
    stream.Close
    Set ReadIni = result
End Function

Function Value(map, key, fallback)
    Value = fallback
    If map.Exists(key) Then Value = map(key)
End Function

Function Quote(value)
    If InStr(value, Chr(34)) > 0 Or InStr(value, vbCr) > 0 Or InStr(value, vbLf) > 0 Then Fail "Invalid quoted argument"
    Quote = Chr(34) & value & Chr(34)
End Function

Function Json(value)
    Dim text, i, character, code
    text = ""
    If IsNull(value) Then Json = "null" : Exit Function
    For i = 1 To Len(CStr(value))
        character = Mid(CStr(value),i,1) : code = AscW(character)
        If code < 0 Then code = code+65536
        If code = 34 Or code = 92 Then
            text = text & "\" & character
        ElseIf code < 32 Or code > 126 Then
            text = text & "\u" & Right("0000" & Hex(code),4)
        Else
            text = text & character
        End If
    Next
    Json = Chr(34) & text & Chr(34)
End Function

Sub WriteText(path, text)
    Dim temporary, stream
    temporary = path & ".tmp"
    Set stream = fso.CreateTextFile(temporary, True, False)
    stream.Write text : stream.Close
    If fso.FileExists(path) Then fso.DeleteFile path, True
    fso.MoveFile temporary, path
End Sub

Sub Receipt(stage, fields)
    Dim text
    text = "{""schema_version"":1,""profile_id"":""server2003r2"",""action"":" & Json(action) & ",""stage"":" & Json(stage) & ",""boot_time"":" & Json(BootTime()) & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & fields & "}"
    If Len(text) > 700000 Then Fail "Operation evidence exceeded its size bound"
    WriteText root & "\" & stage & ".json", text
    lastReceiptText = text
    lastReceiptStage = stage
    If Left(stage,14) = "windows-update" Then
        WriteText root & "\windows-update.json",text
        state("state.wu_receipt_sha256") = Hash(root & "\windows-update.json")
    End If
End Sub

Sub SaveState(stage)
    Dim text, key
    state("state.stage") = stage
    text = "[state]" & vbCrLf
    For Each key In state.Keys
        text = text & Mid(key, 7) & "=" & state(key) & vbCrLf
    Next
    WriteText root & "\private\state.ini", text
End Sub

Sub Fail(message)
    WScript.StdErr.WriteLine "Moxpack NT5: " & message
    WScript.Quit 1
End Sub

Function BootTime()
    Dim os
    For Each os In wmi.ExecQuery("SELECT LastBootUpTime FROM Win32_OperatingSystem")
        BootTime = os.LastBootUpTime : Exit Function
    Next
    Fail "Boot evidence is unavailable"
End Function

Function ScriptHash(path)
    Dim process, result, errors, diagnostic
    ' Machine-readable output uses StdOut explicitly, including batch mode.
    ' A Node.js installation can change .js associations; select classic WSH.
    Set process = shell.Exec("cscript.exe //E:JScript //Nologo " & Quote(root & "\HashFile.js") & " " & Quote(path))
    result = process.StdOut.ReadAll
    If Right(result,2) = vbCrLf Then result = Left(result,Len(result)-2)
    errors = process.StdErr.ReadAll
    Do While process.Status = 0 : WScript.Sleep 100 : Loop
    If process.ExitCode <> 0 Or Len(result) <> 64 Or Not WuMatches("^[a-f0-9]{64}$",result) Then
        diagnostic = "{""schema_version"":1,""operation"":""hash"",""passed"":false,""child_exit_code"":" & process.ExitCode & ",""stdout_length"":" & Len(result) & ",""stderr_length"":" & Len(errors) & ",""stdout"":" & Json(Left(result,256)) & ",""stderr"":" & Json(Left(errors,4096)) & "}"
        WriteText root & "\hash-failure.json",diagnostic
        Fail "File hash failed; child exit code " & process.ExitCode & "; stderr: " & Left(Replace(errors,vbCrLf," "),1024)
    End If
    ScriptHash = LCase(result)
End Function

Sub EnsureNativeHashTool()
    Dim path
    If nativeHashVerified = True Then Exit Sub
    If Value(config,"build.hash_tool_path","") <> "tools\7za.exe" Then Fail "Unexpected native hash tool path"
    If Not WuMatches("^[a-f0-9]{64}$",Value(config,"build.hash_tool_sha256","")) Then Fail "Native hash tool pin is missing"
    path = root & "\tools\7za.exe"
    If Not fso.FileExists(path) Then Fail "Pinned native hash tool is missing"
    If CDbl(fso.GetFile(path).Size) <> CDbl(config("build.hash_tool_bytes")) Then Fail "Native hash tool size differs"
    If ScriptHash(path) <> config("build.hash_tool_sha256") Then Fail "Native hash tool SHA-256 differs"
    nativeHashVerified = True
End Sub

Function Hash(path)
    Dim process, output, errors, expression, lines, line, matches, match, count, result, expectedSize
    ' Measure the manifest independently of the tool it pins; status polls only
    ' hash this small file and do not need to start the native helper.
    If LCase(path) = LCase(root & "\bootstrap.ini") Then
        If IsEmpty(manifestDigest) Then manifestDigest = ScriptHash(path)
        Hash = manifestDigest : Exit Function
    End If
    If Not fso.FileExists(path) Then Hash = ScriptHash(path) : Exit Function
    EnsureNativeHashTool
    expectedSize = CDbl(fso.GetFile(path).Size)
    Set process = shell.Exec(Quote(root & "\tools\7za.exe") & " h -scrcSHA256 -ba -spf -- " & Quote(path))
    output = process.StdOut.ReadAll : errors = process.StdErr.ReadAll
    Do While process.Status = 0 : WScript.Sleep 20 : Loop
    If process.ExitCode <> 0 Then
        WriteText root & "\hash-failure.json", "{""schema_version"":1,""operation"":""native-hash"",""passed"":false,""child_exit_code"":" & process.ExitCode & ",""stdout"":" & Json(Left(output,4096)) & ",""stderr"":" & Json(Left(errors,4096)) & "}"
        Fail "Native SHA-256 failed; stderr: " & Left(Replace(errors,vbCrLf," "),1024)
    End If
    Set expression = New RegExp
    expression.Pattern = "^([a-fA-F0-9]{64})[ \t]+([0-9]+)[ \t]+(.+)$"
    count = 0
    For Each line In Split(Replace(output,vbCr,""),vbLf)
        If Len(line) > 0 Then
            Set matches = expression.Execute(line)
            If matches.Count <> 1 Then Fail "Native SHA-256 returned an unexpected output row"
            Set match = matches(0)
            If CDbl(match.SubMatches(1)) <> expectedSize Then Fail "Native SHA-256 byte count differs"
            If LCase(fso.GetAbsolutePathName(match.SubMatches(2))) <> LCase(fso.GetAbsolutePathName(path)) Then Fail "Native SHA-256 path differs"
            result = LCase(match.SubMatches(0)) : count = count+1
        End If
    Next
    If count <> 1 Then Fail "Native SHA-256 must return exactly one file digest"
    Hash = result
End Function

Function Reg(path, fallback)
    Dim number
    On Error Resume Next
    Reg = shell.RegRead(path)
    number = Err.Number
    If number <> 0 Then Err.Clear : Reg = fallback
    On Error GoTo 0
    If number <> 0 And number <> -2147024894 And number <> -2147024893 Then Fail "Registry evidence query failed"
End Function

Function MachineSid()
    Dim account, sid, matches
    matches = 0
    For Each account In wmi.ExecQuery("SELECT SID FROM Win32_UserAccount WHERE LocalAccount=True")
        sid = account.SID
        If Right(sid, 4) = "-500" Then MachineSid = Left(sid, Len(sid)-4) : matches = matches+1
    Next
    If matches <> 1 Then Fail "Exactly one built-in Administrator SID is required"
End Function

Function RequiredDword(registry, key, name)
    Dim names, types, code, i, found, result
    code = registry.EnumValues(&H80000002,key,names,types)
    If code <> 0 Or IsNull(names) Then Err.Raise vbObjectError+220, , "R2 registry key is absent or unreadable"
    found = False
    For i = 0 To UBound(names)
        If LCase(names(i)) = LCase(name) Then
            If types(i) <> 4 Then Err.Raise vbObjectError+221, , "R2 registry evidence must be REG_DWORD"
            found = True
        End If
    Next
    If Not found Then Err.Raise vbObjectError+222, , "R2 registry value is absent"
    code = registry.GetDWORDValue(&H80000002,key,name,result)
    If code <> 0 Or IsNull(result) Or IsEmpty(result) Then Err.Raise vbObjectError+223, , "R2 registry value could not be measured"
    RequiredDword = result
End Function

Function ParseR2Metric(text)
    Dim expression, matches, metric
    Set expression = New RegExp
    expression.Pattern = "^\{""schema_version"":1,""sm_serverr2"":([0-9]{1,10})\}$"
    Set matches = expression.Execute(text)
    If matches.Count <> 1 Then Err.Raise vbObjectError+224, , "R2 probe returned invalid evidence"
    metric = CDbl(matches(0).SubMatches(0))
    If metric <= 0 Or metric > 2147483647 Then Err.Raise vbObjectError+225, , "Native system metric does not identify Server 2003 R2"
    ParseR2Metric = CLng(metric)
End Function

Function DriverEvidenceJson()
    If Value(state,"state.driver_setup_manifest_sha256","") <> Hash(root & "\bootstrap.ini") Then Fail "Driver installer receipt belongs to another manifest"
    If Value(state,"state.driver_setup_exit_code","") <> "0" Then Fail "Driver installer did not succeed"
    If Not WuMatches("^[0-9]{14}\.[0-9]{6}[+-][0-9]{3}$",Value(state,"state.driver_setup_boot","")) Then Fail "Driver installer boot evidence is absent"
    If BootTime() = state("state.driver_setup_boot") Then Fail "Driver completion requires a new normal boot"
    If Not WuMatches("^[a-f0-9]{64}$",Value(state,"state.driver_setup_receipt_sha256","")) Then Fail "Driver installer receipt binding is absent"
    If Hash(root & "\driver-install.json") <> state("state.driver_setup_receipt_sha256") Then Fail "Driver installer receipt changed"
    DriverEvidenceJson = "{""helper_sha256"":" & Json(config("build.driver_helper_sha256")) & ",""trust_sha256"":" & Json(config("build.driver_trust_sha256")) & ",""setup_receipt_sha256"":" & Json(state("state.driver_setup_receipt_sha256")) & ",""setup_boot_time"":" & Json(state("state.driver_setup_boot")) & ",""setup_exit_code"":0,""setup_manifest_sha256"":" & Json(state("state.driver_setup_manifest_sha256")) & "}"
End Function

Function PayloadFilePin(relative)
    Dim index, section, found
    found = ""
    For index = 0 To CLng(config("build.file_count"))-1
        section = "file" & CStr(index)
        If StrComp(config(section & ".path"),relative,vbTextCompare) = 0 Then
            If found <> "" Then Fail "Driver payload has duplicate file pins"
            found = section
        End If
    Next
    If found = "" Then Fail "Driver payload file lacks an immutable pin"
    PayloadFilePin = found
End Function

Sub VerifyDriverPayload(relative)
    Dim section, path
    section = PayloadFilePin(relative) : path = root & "\" & relative
    If Not fso.FileExists(path) Then Fail "Pinned driver payload file is absent"
    If CDbl(fso.GetFile(path).Size) <> CDbl(config(section & ".bytes")) Then Fail "Pinned driver payload byte count differs"
    If Hash(path) <> config(section & ".sha256") Then Fail "Pinned driver payload SHA-256 differs"
End Sub

Function DriverFileJson(path,relative)
    Dim section, actualHash, actualBytes
    VerifyDriverPayload relative
    section = PayloadFilePin(relative)
    If Not fso.FileExists(path) Then Fail "Installed serial driver file is absent"
    actualBytes = CDbl(fso.GetFile(path).Size)
    actualHash = Hash(path)
    If actualBytes <> CDbl(config(section & ".bytes")) Or actualHash <> config(section & ".sha256") Then Fail "Installed serial driver bytes differ from the pinned source"
    DriverFileJson = "{""path"":" & Json(path) & ",""sha256"":" & Json(actualHash) & ",""bytes"":" & CStr(actualBytes) & "}"
End Function

Function DriverVerificationJson()
    Dim relative, process, started, output, errors
    If Value(config,"build.driver_helper_path","") <> "tools\driverinstall.exe" Then Fail "Unexpected driver verification helper path"
    If Hash(root & "\tools\driverinstall.exe") <> config("build.driver_helper_sha256") Then Fail "Driver verification helper SHA-256 differs"
    For Each relative In Array("drivers\vioserial\vioser.inf","drivers\vioserial\vioser.cat","drivers\vioserial\vioser.sys","drivers\vioserial\WdfCoInstaller01009.dll")
        VerifyDriverPayload relative
    Next
    Set process = shell.Exec(Quote(root & "\tools\driverinstall.exe") & " --verify")
    started = Now
    Do While process.Status = 0
        If DateDiff("s",started,Now) >= 120 Then
            process.Terminate
            Fail "Read-only driver verification exceeded its bounded deadline"
        End If
        WScript.Sleep 100
    Loop
    output = process.StdOut.ReadAll : errors = process.StdErr.ReadAll
    If process.ExitCode <> 0 Or Len(errors) <> 0 Or Len(output) > 16384 Then
        WriteText root & "\driver-verification-failure.json", "{""schema_version"":1,""action"":""driver-verify"",""passed"":false,""exit_code"":" & process.ExitCode & ",""helper_stdout"":" & Json(Left(output,16384)) & ",""helper_stderr"":" & Json(Left(errors,4096)) & "}"
        Fail "Native installed-driver verification failed"
    End If
    If Right(output,2) = vbCrLf Then output = Left(output,Len(output)-2)
    If Right(output,1) = vbLf Then output = Left(output,Len(output)-1)
    output = Trim(output)
    If Left(output,1) <> "{" Or Right(output,1) <> "}" Then Fail "Native driver verification receipt is malformed"
    DriverVerificationJson = "{""schema_version"":1,""profile_id"":""server2003r2"",""action"":""driver-verify"",""passed"":true,""exit_code"":0,""boot_time"":" & Json(BootTime()) & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & ",""helper_sha256"":" & Json(config("build.driver_helper_sha256")) & ",""trust_sha256"":" & Json(config("build.driver_trust_sha256")) & ",""helper"":" & output & "}"
End Function

Function SignedSerialDriversJson()
    SignedSerialDriversJson = SerialDriversJson("C:\WINDOWS")
End Function

Function SerialDriversJson(windowsDirectory)
    Dim devices, device, driver, prefix, identifier, count, text, separator, inf, sys
    Set devices = CreateObject("Scripting.Dictionary")
    devices.CompareMode = vbTextCompare
    prefix = config("build.driver_hardware_id") & "\"
    For Each device In wmi.ExecQuery("SELECT DeviceID,ConfigManagerErrorCode FROM Win32_PnPEntity")
        If Not IsNull(device.DeviceID) Then
            If StrComp(Left(device.DeviceID,Len(prefix)),prefix,vbTextCompare) = 0 Then
                devices(device.DeviceID) = device.ConfigManagerErrorCode
            End If
        End If
    Next
    count = 0 : text = "[" : separator = ""
    For Each driver In wmi.ExecQuery("SELECT DeviceName,DeviceID,DriverVersion,InfName,IsSigned FROM Win32_PnPSignedDriver")
        If Not IsNull(driver.DeviceID) Then
            identifier = driver.DeviceID
            If StrComp(Left(identifier,Len(prefix)),prefix,vbTextCompare) = 0 Then
                If Not devices.Exists(identifier) Then Fail "Serial device health evidence is absent"
                If IsNull(devices(identifier)) Or IsEmpty(devices(identifier)) Then Fail "Serial device health is unknown"
                If devices(identifier) <> 0 Then Fail "Serial device has a Configuration Manager error"
                ' NT5 reported False for this Authenticode-trusted installed driver.
                ' Retain that WMI observation; independent native trust is mandatory.
                If VarType(driver.IsSigned) <> vbBoolean Then Fail "Serial driver WMI signature observation is absent"
                If IsNull(driver.DriverVersion) Then Fail "Serial driver version is absent"
                If driver.DriverVersion <> config("build.driver_version") Then Fail "Serial driver version differs"
                If VarType(driver.InfName) <> vbString Then Fail "Installed serial INF identity is absent"
                If Not WuMatches("^oem[0-9]+\.inf$",LCase(driver.InfName)) Then Fail "Unexpected installed serial INF identity"
                inf = DriverFileJson(windowsDirectory & "\INF\" & LCase(driver.InfName),"drivers\vioserial\vioser.inf")
                sys = DriverFileJson(windowsDirectory & "\System32\drivers\vioser.sys","drivers\vioserial\vioser.sys")
                count = count+1
                text = text & separator & "{""device_name"":" & Json(driver.DeviceName) & ",""device_id"":" & Json(identifier) & ",""driver_version"":" & Json(driver.DriverVersion) & ",""inf_name"":" & Json(LCase(driver.InfName)) & ",""is_signed"":" & WuBool(driver.IsSigned) & ",""config_manager_error_code"":0,""installed_inf"":" & inf & ",""installed_sys"":" & sys & "}" : separator = ","
            End If
        End If
    Next
    If count = 0 Or count <> devices.Count Then Fail "Every pinned serial device must have an identified healthy driver"
    SerialDriversJson = text & "]"
End Function

Function R2EvidenceJson()
    Dim registry, key, marker, build, process, output, errors, path, metric
    If Value(state,"state.r2_setup_manifest_sha256","") <> Hash(root & "\bootstrap.ini") Then Fail "R2 installer receipt belongs to another manifest"
    If Value(state,"state.r2_setup_exit_code","") <> "0" And Value(state,"state.r2_setup_exit_code","") <> "3010" Then Fail "R2 installer did not succeed"
    If Not WuMatches("^[0-9]{14}\.[0-9]{6}[+-][0-9]{3}$",Value(state,"state.r2_setup_boot","")) Then Fail "R2 installer boot evidence is absent"
    If BootTime() = state("state.r2_setup_boot") Then Fail "R2 completion requires a new normal boot"
    If Not WuMatches("^[a-f0-9]{64}$",Value(state,"state.r2_setup_receipt_sha256","")) Then Fail "R2 installer receipt binding is absent"
    If Hash(root & "\r2-install.json") <> state("state.r2_setup_receipt_sha256") Then Fail "R2 installer receipt changed"
    Set registry = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\default:StdRegProv")
    key = "SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup"
    marker = RequiredDword(registry,key,"Installed")
    build = RequiredDword(registry,key,"R2BuildNumber")
    ' Original SP2 SETUP2's final completion stage writes Installed=0, not 1.
    ' The marker alone is insufficient: bind successful setup, reboot and the
    ' documented native SM_SERVERR2 measurement as independent requirements.
    If marker <> 0 Or build <> CLng(config("build.r2_build_number")) Then Fail "R2 completion registry evidence differs"
    If Value(config,"build.r2_probe_path","") <> "tools\r2probe.exe" Then Fail "Unexpected R2 probe path"
    path = root & "\tools\r2probe.exe"
    If Not fso.FileExists(path) Then Fail "Pinned R2 probe is missing"
    If CDbl(fso.GetFile(path).Size) <> CDbl(config("build.r2_probe_bytes")) Then Fail "R2 probe size differs"
    If Hash(path) <> config("build.r2_probe_sha256") Then Fail "R2 probe SHA-256 differs"
    Set process = shell.Exec(Quote(path))
    output = process.StdOut.ReadAll : errors = process.StdErr.ReadAll
    Do While process.Status = 0 : WScript.Sleep 20 : Loop
    If process.ExitCode <> 0 Or Len(errors) <> 0 Then Fail "Native R2 probe failed"
    If Right(output,2) = vbCrLf Then output = Left(output,Len(output)-2)
    metric = ParseR2Metric(output)
    R2EvidenceJson = "{""installed_marker"":" & marker & ",""installed_marker_type"":""REG_DWORD"",""build_number"":" & build & ",""build_number_type"":""REG_DWORD"",""sm_serverr2"":" & metric & ",""probe_sha256"":" & Json(config("build.r2_probe_sha256")) & ",""setup_receipt_sha256"":" & Json(state("state.r2_setup_receipt_sha256")) & ",""setup_boot_time"":" & Json(state("state.r2_setup_boot")) & ",""setup_exit_code"":" & CLng(state("state.r2_setup_exit_code")) & ",""setup_manifest_sha256"":" & Json(state("state.r2_setup_manifest_sha256")) & "}"
End Function

Function R2Members()
    Dim result, index, section, path, name, total
    Set result = CreateObject("Scripting.Dictionary")
    result.CompareMode = vbTextCompare : total = CDbl(0)
    For index = 0 To CLng(config("build.file_count"))-1
        section = "file" & CStr(index)
        path = config(section & ".path")
        If StrComp(Left(path,3),"R2\",vbTextCompare) = 0 Then
            name = Mid(path,4)
            RequireR2Path name
            If result.Exists(name) Then Fail "Duplicate CD2 member identity"
            If CDbl(config(section & ".bytes")) < 0 Or CDbl(config(section & ".bytes")) > 536870912 Then Fail "CD2 member size exceeds its bound"
            If Not WuMatches("^[a-f0-9]{64}$",config(section & ".sha256")) Then Fail "CD2 member hash is absent"
            result.Add name,section
            total = total+CDbl(config(section & ".bytes"))
        End If
    Next
    If result.Count < 1 Or result.Count > 4096 Or total > 1073741824 Then Fail "CD2 member inventory exceeds its bound"
    If result.Count <> CLng(config("build.r2_archive_members")) Or total <> CDbl(config("build.r2_archive_unpacked_bytes")) Then Fail "CD2 member totals differ"
    Set R2Members = result
End Function

Sub RequireR2Path(path)
    Dim part
    If Len(path) < 1 Or Len(path) > 220 Or Not WuMatches("^[A-Za-z0-9_. \\~\-]+$",path) Then Fail "Unsafe CD2 member path"
    For Each part In Split(path,"\")
        If part = "" Or part = "." Or part = ".." Or Right(part,1) = "." Or Right(part,1) = " " Then Fail "Ambiguous CD2 member path"
        If WuMatches("^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$",LCase(part)) Then Fail "Reserved CD2 member path"
    Next
End Sub

Sub VerifyR2Archive()
    Dim members
    If Value(config,"build.r2_archive_path","") <> "packages\r2-cd2.zip" Then Fail "Unexpected CD2 archive path"
    If Not WuMatches("^[a-f0-9]{64}$",Value(config,"build.r2_archive_sha256","")) Then Fail "CD2 archive pin is absent"
    If CDbl(config("build.r2_archive_bytes")) < 1 Or CDbl(config("build.r2_archive_bytes")) > 1077936128 Then Fail "CD2 archive container exceeds its bound"
    If Not fso.FileExists(root & "\packages\r2-cd2.zip") Then Fail "Original CD2 archive is missing"
    If CDbl(fso.GetFile(root & "\packages\r2-cd2.zip").Size) <> CDbl(config("build.r2_archive_bytes")) Then Fail "CD2 archive size changed"
    If Hash(root & "\packages\r2-cd2.zip") <> config("build.r2_archive_sha256") Then Fail "CD2 archive SHA-256 changed"
    Set members = R2Members()
End Sub

Sub CheckR2ListingBlock(block,members,seen)
    Dim name,section,key
    If block.Count = 0 Then Exit Sub
    For Each key In Array("Path","Folder","Size","Packed Size","Encrypted","Method")
        If Not block.Exists(key) Then Fail "CD2 archive listing lacks a required member field"
    Next
    name = Replace(block("Path"),"/","\")
    RequireR2Path name
    If Not members.Exists(name) Or seen.Exists(name) Then Fail "CD2 archive has an extra or duplicate member"
    section = members(name)
    If block("Folder") <> "-" Or block("Encrypted") <> "-" Or block("Method") <> "Store" Then Fail "CD2 archive member is not an unencrypted stored file"
    If Not WuMatches("^[0-9]+$",block("Size")) Or Not WuMatches("^[0-9]+$",block("Packed Size")) Then Fail "CD2 archive member size is invalid"
    If CDbl(block("Size")) <> CDbl(config(section & ".bytes")) Or CDbl(block("Packed Size")) <> CDbl(config(section & ".bytes")) Then Fail "CD2 archive listing size differs from original media"
    seen.Add name,True
End Sub

Sub VerifyR2Listing(text,members)
    Dim seen,block,line,equals,key
    Set seen = CreateObject("Scripting.Dictionary") : seen.CompareMode = vbTextCompare
    Set block = CreateObject("Scripting.Dictionary")
    If Len(text) > 8388608 Then Fail "CD2 archive listing exceeds its bound"
    For Each line In Split(Replace(text,vbCr,""),vbLf)
        If Len(line) = 0 Then
            CheckR2ListingBlock block,members,seen
            Set block = CreateObject("Scripting.Dictionary")
        Else
            equals = InStr(line," = ")
            If equals < 2 Or Len(line) > 1024 Or block.Count >= 64 Then Fail "CD2 archive listing has an unexpected row"
            key = Left(line,equals-1)
            If block.Exists(key) Then Fail "CD2 archive listing repeats a member field"
            block.Add key,Mid(line,equals+3)
        End If
    Next
    CheckR2ListingBlock block,members,seen
    If seen.Count <> members.Count Then Fail "CD2 archive listing does not contain every original member"
End Sub

Function RunR2ArchiveTool(arguments,stem,started)
    Dim process,command,outputPath,errorPath,stream,output
    outputPath = root & "\private\" & stem & ".stdout"
    errorPath = root & "\private\" & stem & ".stderr"
    If fso.FileExists(outputPath) Or fso.FileExists(errorPath) Then Fail "Earlier CD2 extraction diagnostics remain"
    command = Quote(root & "\tools\7za.exe") & " " & arguments & " >" & Quote(outputPath) & " 2>" & Quote(errorPath)
    ' Each operand is already quoted and validated; cmd requires one additional
    ' outer quote pair around the command, including its redirections.
    Set process = shell.Exec("C:\WINDOWS\System32\cmd.exe /d /s /c " & Chr(34) & command & Chr(34))
    Do While process.Status = 0
        If DateDiff("s",started,Now) >= 600 Then
            shell.Run "C:\WINDOWS\System32\taskkill.exe /PID " & process.ProcessID & " /T /F",0,True
            Fail "CD2 extraction exceeded its bounded deadline"
        End If
        WScript.Sleep 100
    Loop
    If Not fso.FileExists(outputPath) Or Not fso.FileExists(errorPath) Then Fail "CD2 extraction diagnostics are absent"
    If fso.GetFile(outputPath).Size > 8388608 Or fso.GetFile(errorPath).Size > 65536 Then Fail "CD2 extraction diagnostics exceed their bounds"
    If process.ExitCode <> 0 Or fso.GetFile(errorPath).Size <> 0 Then Fail "Pinned CD2 archive tool failed; private extraction diagnostics retained"
    Set stream = fso.OpenTextFile(outputPath,1,False)
    output = ""
    If Not stream.AtEndOfStream Then output = stream.ReadAll
    stream.Close
    RunR2ArchiveTool = output
End Function

Sub WalkR2Tree(folder,prefix,members,seen,verifyHashes)
    Dim file,child,name,section,key,allowed
    If folder.Attributes And 1024 Then Fail "CD2 extraction contains a redirected directory"
    For Each file In folder.Files
        name = prefix & file.Name
        If file.Attributes And 1024 Then Fail "CD2 extraction contains a redirected file"
        If Not members.Exists(name) Or seen.Exists(name) Then Fail "CD2 extraction has an extra or duplicate file"
        section = members(name)
        If CDbl(file.Size) <> CDbl(config(section & ".bytes")) Then Fail "Extracted CD2 member size differs from original media"
        If verifyHashes Then
            If Hash(file.Path) <> config(section & ".sha256") Then Fail "Extracted CD2 member SHA-256 differs from original media"
        End If
        seen.Add name,True
    Next
    For Each child In folder.SubFolders
        name = prefix & child.Name & "\" : allowed = False
        For Each key In members.Keys
            If StrComp(Left(key,Len(name)),name,vbTextCompare) = 0 Then allowed = True : Exit For
        Next
        If Not allowed Then Fail "CD2 extraction has an unexpected directory"
        WalkR2Tree child,name,members,seen,verifyHashes
    Next
End Sub

Sub VerifyR2Tree(path,verifyHashes)
    Dim members,seen
    Set members = R2Members()
    Set seen = CreateObject("Scripting.Dictionary") : seen.CompareMode = vbTextCompare
    If Not fso.FolderExists(path) Then Fail "Extracted CD2 directory is absent"
    WalkR2Tree fso.GetFolder(path),"",members,seen,verifyHashes
    If seen.Count <> members.Count Then Fail "CD2 extraction is incomplete"
End Sub

Function R2PayloadEvidenceJson()
    Dim completed,intent,receiptHash
    If fso.FolderExists(root & "\R2.extracting") Or fso.FileExists(root & "\R2.extracting") Then Fail "Unfinished CD2 extraction remains"
    If Not fso.FileExists(root & "\private\r2-extraction.ini") Then Fail "CD2 extraction completion evidence is absent"
    Set completed = ReadIni(root & "\private\r2-extraction.ini")
    Set intent = ReadIni(root & "\private\r2-extraction-intent.ini")
    If Value(completed,"r2.manifest_sha256","") <> Hash(root & "\bootstrap.ini") Or Value(intent,"r2.manifest_sha256","") <> Hash(root & "\bootstrap.ini") Then Fail "CD2 extraction belongs to another manifest"
    If Value(completed,"r2.archive_sha256","") <> config("build.r2_archive_sha256") Or Value(intent,"r2.archive_sha256","") <> config("build.r2_archive_sha256") Then Fail "CD2 extraction archive binding differs"
    receiptHash = Value(completed,"r2.receipt_sha256","")
    If Not WuMatches("^[a-f0-9]{64}$",receiptHash) Then Fail "CD2 extraction receipt binding is absent"
    If Hash(root & "\r2-payload.json") <> receiptHash Then Fail "Original CD2 extraction receipt changed"
    If Not WuMatches("^[0-9]{14}\.[0-9]{6}[+-][0-9]{3}$",Value(completed,"r2.boot_time","")) Then Fail "CD2 extraction boot evidence is absent"
    R2PayloadEvidenceJson = "{""archive_sha256"":" & Json(config("build.r2_archive_sha256")) & ",""archive_bytes"":" & config("build.r2_archive_bytes") & ",""member_count"":" & config("build.r2_archive_members") & ",""unpacked_bytes"":" & config("build.r2_archive_unpacked_bytes") & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & ",""extraction_boot_time"":" & Json(completed("r2.boot_time")) & ",""extraction_receipt_sha256"":" & Json(receiptHash) & "}"
End Function

Sub EnsureR2Payload()
    Dim members,output,started,text,evidence
    VerifyR2Archive
    If fso.FileExists(root & "\private\r2-extraction.ini") Then
        evidence = R2PayloadEvidenceJson()
        VerifyR2Tree root & "\R2",True
        Exit Sub
    End If
    If fso.FileExists(root & "\private\r2-extraction-intent.ini") Or fso.FolderExists(root & "\R2") Or fso.FileExists(root & "\R2") Or fso.FolderExists(root & "\R2.extracting") Or fso.FileExists(root & "\R2.extracting") Or fso.FileExists(root & "\r2-payload.json") Then Fail "Refusing mixed or previously attempted CD2 extraction"
    text = "[r2]" & vbCrLf & "manifest_sha256=" & Hash(root & "\bootstrap.ini") & vbCrLf & "archive_sha256=" & config("build.r2_archive_sha256") & vbCrLf
    WriteText root & "\private\r2-extraction-intent.ini",text
    Set members = R2Members() : started = Now
    output = RunR2ArchiveTool("l -slt -ba -tzip -- " & Quote(root & "\packages\r2-cd2.zip"),"r2-list",started)
    VerifyR2Listing output,members
    fso.CreateFolder root & "\R2.extracting"
    output = RunR2ArchiveTool("x -tzip -y -bso0 -bsp0 -o" & Quote(root & "\R2.extracting") & " -- " & Quote(root & "\packages\r2-cd2.zip"),"r2-extract",started)
    VerifyR2Tree root & "\R2.extracting",True
    fso.MoveFolder root & "\R2.extracting",root & "\R2"
    Receipt "r2-payload", ",""passed"":true,""archive_sha256"":" & Json(config("build.r2_archive_sha256")) & ",""archive_bytes"":" & config("build.r2_archive_bytes") & ",""member_count"":" & config("build.r2_archive_members") & ",""unpacked_bytes"":" & config("build.r2_archive_unpacked_bytes")
    text = text & "receipt_sha256=" & Hash(root & "\r2-payload.json") & vbCrLf & "boot_time=" & BootTime() & vbCrLf
    WriteText root & "\private\r2-extraction.ini",text
End Sub

Sub VerifyPayload()
    Dim i, section, path, evidence
    evidence = R2PayloadEvidenceJson()
    VerifyR2Tree root & "\R2",False
    VerifyManifestFiles
End Sub

Sub VerifyManifestFiles()
    Dim i, section, path
    For i = 0 To CLng(config("build.file_count"))-1
        section = "file" & i & "."
        path = root & "\" & config(section & "path")
        If Not fso.FileExists(path) Then Fail "Pinned payload is missing"
        If CDbl(fso.GetFile(path).Size) <> CDbl(config(section & "bytes")) Then Fail "Pinned payload size changed"
        If Hash(path) <> config(section & "sha256") Then Fail "Pinned payload SHA-256 changed"
    Next
End Sub

Sub RequirePreLogonCompletion()
    Dim name,path,stream,value
    For Each name In Array("prelogon","prelogon-add","prelogon-query")
        path = root & "\private\" & name & ".exit-code.txt"
        If Not fso.FileExists(path) Then Fail "Native pre-logon completion evidence is absent"
        If fso.GetFile(path).Size <> 3 Then Fail "Native pre-logon completion evidence is not an exact exit zero"
        Set stream = fso.OpenTextFile(path,1,False)
        value = stream.ReadAll : stream.Close
        If value <> "0" & vbCrLf Then Fail "Native pre-logon command did not complete successfully"
    Next
End Sub

Sub NormalReboot(nextStage)
    Dim operation
    operation = "{""receipt_path"":" & Json(root & "\" & lastReceiptStage & ".json") & ",""receipt_sha256"":" & Json(Hash(root & "\" & lastReceiptStage & ".json")) & "}"
    state("state.wu_complete") = "0"
    state("state.wu_clean_scan_boot") = ""
    state("state.previous_boot") = BootTime()
    SaveState nextStage
    Receipt "reboot-request", ",""passed"":true,""reboot_required"":true,""next_stage"":" & Json(nextStage) & ",""patch_index"":" & CLng(Value(state,"state.patch_index","0")) & ",""operation"":" & operation
    If shell.Run("shutdown.exe /r /t 10", 0, True) <> 0 Then Fail "Normal reboot request failed"
    If fso.FileExists(lockPath) Then fso.DeleteFile lockPath, True
    EmitReceipt True
    WScript.Quit 0
End Sub

Sub Bootstrap()
    Dim code, acl, registry, process, started, output, errors
    If Value(state, "state.stage", "") <> "" Then Fail "Bootstrap has already been attempted"
    Set acl = shell.Exec("cacls.exe C:\Moxpack\private /T /G Administrators:F SYSTEM:F")
    acl.StdIn.WriteLine "Y" : acl.StdIn.Close
    Do While acl.Status = 0 : WScript.Sleep 100 : Loop
    If acl.ExitCode <> 0 Then Fail "Could not restrict private answer-file access"
    EnsureR2Payload
    VerifyPayload
    RequirePreLogonCompletion
    Set registry = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\default:StdRegProv")
    If RequiredDword(registry,"SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup","cd2chain") <> 0 Then Fail "R2 pre-logon continuation marker differs"
    code = shell.Run("schtasks.exe /Create /TN MoxpackNT5Resume /SC ONSTART /RU SYSTEM /TR " & Quote("cscript.exe //B //Nologo C:\Moxpack\Bootstrap.vbs resume"), 0, True)
    If code <> 0 Then Fail "Could not create the bounded startup continuation task"
    If Value(config,"build.driver_helper_path","") <> "tools\driverinstall.exe" Then Fail "Unexpected driver helper path"
    If Hash(root & "\tools\driverinstall.exe") <> config("build.driver_helper_sha256") Then Fail "Driver helper SHA-256 differs"
    SaveState "driver-installing"
    Set process = shell.Exec(Quote(root & "\tools\driverinstall.exe"))
    started = Now
    Do While process.Status = 0
        If DateDiff("s",started,Now) >= 600 Then
            process.Terminate
            Receipt "driver-install", ",""passed"":false,""failure"":""helper_timeout"""
            Fail "Driver installation exceeded its bounded deadline"
        End If
        WScript.Sleep 100
    Loop
    output = process.StdOut.ReadAll : errors = process.StdErr.ReadAll
    code = process.ExitCode
    If code <> 0 Or Len(errors) <> 0 Or Len(output) > 16384 Then
        Receipt "driver-install", ",""passed"":false,""exit_code"":" & code & ",""helper_stdout"":" & Json(Left(output,16384)) & ",""helper_stderr"":" & Json(Left(errors,4096))
        Fail "Native signed-driver installation failed"
    End If
    If Right(output,2) = vbCrLf Then output = Left(output,Len(output)-2)
    If Right(output,1) = vbLf Then output = Left(output,Len(output)-1)
    output = Trim(output)
    If Left(output,1) <> "{" Or Right(output,1) <> "}" Then Fail "Native driver receipt is malformed"
    Receipt "driver-install", ",""passed"":true,""exit_code"":0,""helper_sha256"":" & Json(config("build.driver_helper_sha256")) & ",""helper"":" & output
    state("state.driver_setup_exit_code") = "0"
    state("state.driver_setup_boot") = BootTime()
    state("state.driver_setup_receipt_sha256") = Hash(root & "\driver-install.json")
    state("state.driver_setup_manifest_sha256") = Hash(root & "\bootstrap.ini")
    NormalReboot "driver-reboot"
End Sub

Sub ContinueBootstrap()
    Dim code, evidence
    VerifyPayload
    evidence = DriverEvidenceJson()
    evidence = DriverVerificationJson()
    evidence = SignedSerialDriversJson()
    SaveState "r2-installing"
    ' Original R2Setup.chm requires cmd /c to wait for setup and documents /sr
    ' to suppress its reboot; only NormalReboot owns the continuation boundary.
    code = shell.Run("C:\WINDOWS\System32\cmd.exe /d /s /c " & Chr(34) & Quote(root & "\R2\CMPNENTS\R2\SETUP2.EXE") & " /q /a /sr" & Chr(34), 0, True)
    Receipt "r2-install", ",""passed"":" & WuBool(code=0 Or code=3010) & ",""exit_code"":" & CStr(code) & ",""installer_sha256"":" & Json(config("build.r2_installer_sha256"))
    If code <> 0 And code <> 3010 Then Fail "R2 component installation failed"
    state("state.r2_setup_exit_code") = CStr(code)
    state("state.r2_setup_boot") = BootTime()
    state("state.r2_setup_receipt_sha256") = Hash(root & "\r2-install.json")
    state("state.r2_setup_manifest_sha256") = Hash(root & "\bootstrap.ini")
    SaveState "qga-installing"
    code = shell.Run("msiexec.exe /i " & Quote(root & "\packages\qga.msi") & " /qn /norestart /l*v " & Quote(root & "\qga-install.log"), 0, True)
    Receipt "qga-install", ",""exit_code"":" & CStr(code)
    If code <> 0 And code <> 3010 Then Fail "QGA installation failed"
    NormalReboot "bootstrap-reboot"
End Sub

Sub ResumeBoot()
    Dim stage, service, ready, count, r2
    stage = Value(state, "state.stage", "")
    If stage = "sealed" Then FirstBoot : Exit Sub
    If stage <> "driver-reboot" And stage <> "bootstrap-reboot" And stage <> "patch-reboot" And stage <> "windows-update-reboot" And stage <> "audit-reboot" Then Fail "No completed operation authorizes resume"
    If BootTime() = Value(state, "state.previous_boot", "") Then Fail "Expected a new boot before resuming"
    If stage = "driver-reboot" Then ContinueBootstrap : Exit Sub
    If stage = "bootstrap-reboot" Then
        r2 = DriverEvidenceJson()
        r2 = DriverVerificationJson()
        r2 = SignedSerialDriversJson()
        r2 = R2EvidenceJson()
        ready = False
        For count = 1 To 36
            For Each service In wmi.ExecQuery("SELECT State,StartMode,ExitCode FROM Win32_Service WHERE Name='QEMU-GA'")
                If service.State = "Running" Then ready = True
                If service.StartMode <> "Auto" Or (service.ExitCode <> 0 And service.ExitCode <> 1077) Then Fail "QGA automatic service startup failed"
            Next
            If ready Then Exit For
            WScript.Sleep 5000
        Next
        If Not ready Then Fail "QGA service is not running"
        ' Handoff needs no automatic interactive sign-in.
        shell.RegWrite "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon", "0", "REG_SZ"
        DeleteReg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword"
        DeleteReg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoLogonCount"
        state("state.patch_index") = 0
    End If
    If stage = "patch-reboot" And CLng(Value(state,"state.patch_index","0")) = 4 Then
        If Value(config,"patch3.id","") <> "KB944036" Or Value(config,"patch3.kind","") <> "ie8" Then Fail "Unexpected IE8 completion boundary"
        ' spupdsvc finishes the original install without an interactive logon.
        ' Keep the operation lock and patch-reboot state until that work ends.
        WaitInternetExplorerSetup DateAdd("s",600,Now)
    End If
    SaveState "ready"
    Receipt "ready", ",""passed"":true,""machine_sid"":" & Json(MachineSid())
End Sub

Sub PatchNext()
    Dim index, prefix, path, kind, code, command
    If Value(state, "state.stage", "") <> "ready" Then Fail "Guest is not ready for an update"
    index = CLng(Value(state, "state.patch_index", "0"))
    If index >= CLng(config("build.patch_count")) Then Fail "All declared updates were already attempted"
    VerifyPayload
    prefix = "patch" & index & "."
    path = root & "\" & config(prefix & "path")
    kind = config(prefix & "kind")
    If index >= CLng(config("build.pre_wu_patch_count")) And kind <> "legacy-update" And kind <> "ie8" And InstalledKb(config(prefix & "id")) Then
        state("state.patch_index") = index+1
        state("state.wu_complete") = "0"
        state("state.wu_clean_scan_boot") = ""
        Receipt "patch-" & index, ",""passed"":true,""kb"":" & Json(config(prefix & "id")) & ",""exit_code"":null,""skipped_installed"":true,""evidence"":""Win32_QuickFixEngineering"",""patch_index_before"":" & index & ",""patch_index_after"":" & (index+1) & ",""reboot_required"":false"
        SaveState "ready"
        Exit Sub
    End If
    If kind = "update-exe" Then
        command = Quote(path) & " /quiet /norestart"
    ElseIf kind = "msi" Then
        command = "msiexec.exe /i " & Quote(path) & " /qn /norestart /l*v " & Quote(root & "\patch-" & index & ".log")
    ElseIf kind = "legacy-update" Then
        command = Quote(path) & " /S /norestart"
    ElseIf kind = "ie8" Then
        command = Ie8InstallerCommand(path, config(prefix & "id"), config(prefix & "reboot_after"))
    Else
        Fail "Unsupported installer kind"
    End If
    state("state.pending_patch") = config(prefix & "id")
    state("state.wu_complete") = "0"
    state("state.wu_clean_scan_boot") = ""
    SaveState "patch-installing"
    code = shell.Run(command, 0, True)
    Receipt "patch-" & index, ",""passed"":" & WuBool(code=0 Or code=3010) & ",""kb"":" & Json(config(prefix & "id")) & ",""exit_code"":" & CStr(code) & ",""patch_index_before"":" & index & ",""patch_index_after"":" & (index+1) & ",""reboot_required"":" & WuBool(code=3010 Or config(prefix & "reboot_after")="1")
    If code <> 0 And code <> 3010 Then Fail "Update failed; it will not be replayed"
    state("state.patch_index") = index+1
    state.Remove "state.pending_patch"
    If code = 3010 Or config(prefix & "reboot_after") = "1" Then NormalReboot "patch-reboot"
    SaveState "ready"
End Sub

Function Ie8InstallerCommand(path, kb, rebootAfter)
    If kb <> "KB944036" Or rebootAfter <> "1" Then Err.Raise vbObjectError+216, , "IE8 requires its fixed component and separate reboot"
    ' The original Microsoft iesetup.exe help documents these exact switches.
    Ie8InstallerCommand = Quote(path) & " /quiet /norestart /update-no"
End Function

Sub EmitReceipt(rebootRequired)
    Dim path, embedded
    path = root & "\" & lastReceiptStage & ".json"
    If action = "windows-update" Then path = root & "\windows-update.json"
    embedded = ""
    If action = "seal" Then embedded = ",""receipt_text"":" & Json(lastReceiptText)
    WScript.StdOut.WriteLine "{""schema_version"":1,""profile_id"":""server2003r2"",""action"":" & Json(action) & ",""stage"":" & Json(lastReceiptStage) & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & ",""boot_time"":" & Json(BootTime()) & ",""passed"":true,""patch_index"":" & CLng(Value(state,"state.patch_index","0")) & ",""pass"":" & CLng(Value(state,"state.wu_pass","0")) & ",""complete"":" & WuBool(Value(state,"state.wu_complete","0")="1") & ",""reboot_required"":" & WuBool(rebootRequired) & ",""receipt_path"":" & Json(path) & ",""receipt_sha256"":" & Json(Hash(path)) & embedded & "}"
End Sub

Function InstalledKb(kb)
    Dim row
    InstalledKb = False
    For Each row In wmi.ExecQuery("SELECT HotFixID FROM Win32_QuickFixEngineering")
        If UCase(Trim(row.HotFixID)) = UCase(kb) Then InstalledKb = True
    Next
End Function

Function PendingFileRename()
    Dim entries, entry
    entries = Reg("HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations",Empty)
    PendingFileRename = False
    If IsArray(entries) Then
        For Each entry In entries
            If Len(CStr(entry)) > 0 Then PendingFileRename = True
        Next
    ElseIf Not IsEmpty(entries) Then
        Fail "Pending rename evidence has an unexpected registry type"
    End If
End Function

Function NumberJson(value)
    If IsNull(value) Or IsEmpty(value) Then NumberJson = "null" Else NumberJson = CStr(value)
End Function

Function RegionalJson()
    ' WScript.Shell accepts HKEY_USERS only in full; HKU is a reg.exe alias.
    RegionalJson = "{""timezone_bias"":" & NumberJson(Reg("HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\Bias",Null)) & ",""timezone_standard_name"":" & Json(Reg("HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\StandardName",Null)) & ",""system_locale"":" & Json(Reg("HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language\Default",Null)) & ",""culture"":" & Json(Reg("HKEY_USERS\.DEFAULT\Control Panel\International\Locale",Null)) & ",""keyboard_layouts"":" & KeyboardJson() & "}"
End Function

Function KeyboardJson()
    Dim registry, names, types, code, i, entry, text, separator
    Set registry = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\default:StdRegProv")
    code = registry.EnumValues(&H80000003,".DEFAULT\Keyboard Layout\Preload",names,types)
    If code <> 0 Or IsNull(names) Then Fail "Default keyboard evidence is unavailable"
    text = "[" : separator = ""
    For i = 0 To UBound(names)
        If types(i) <> 1 Then Fail "Keyboard preload has an unexpected registry type"
        code = registry.GetStringValue(&H80000003,".DEFAULT\Keyboard Layout\Preload",names(i),entry)
        If code <> 0 Then Fail "Keyboard preload could not be measured"
        text = text & separator & Json(entry) : separator = ","
    Next
    KeyboardJson = text & "]"
End Function

Function CleanupJson()
    Dim files, path, present, separator
    files = Array("C:\Sysprep\Sysprep.inf", "C:\WINDOWS\system32\$winnt$.inf", "C:\WINDOWS\system32\winnt.sif", root & "\private\Sysprep.inf")
    present = "[" : separator = ""
    For Each path In files
        If fso.FileExists(path) Then present = present & separator & Json(path) : separator = ","
    Next
    CleanupJson = "{""answer_files"":" & present & "],""default_password_present"":" & WuBool(Not IsEmpty(Reg("HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword",Empty))) & ",""auto_admin_logon"":" & Json(Reg("HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon","missing")) & ",""resume_task_present"":" & WuBool(fso.FileExists(shell.ExpandEnvironmentStrings("%WINDIR%\Tasks\MoxpackNT5Resume.job"))) & "}"
End Function

Sub Readiness()
    WScript.StdOut.WriteLine "{""schema_version"":1,""profile_id"":""server2003r2"",""action"":""status"",""stage"":" & Json(Value(state,"state.stage","")) & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & ",""boot_time"":" & Json(BootTime()) & ",""system_setup"":" & NumberJson(Reg("HKLM\SYSTEM\Setup\SystemSetupInProgress",Null)) & ",""mini_setup"":" & NumberJson(Reg("HKLM\SYSTEM\Setup\MiniSetupInProgress",0)) & ",""first_boot_receipt_present"":" & WuBool(fso.FileExists(root & "\first-boot.json")) & ",""operation_lock_present"":" & WuBool(fso.FileExists(lockPath)) & "}"
End Sub

Function WindowsInstallerJson()
    WindowsInstallerJson = "{""native_version"":" & Json(fso.GetFileVersion("C:\WINDOWS\System32\msi.dll")) & _
        ",""wow64_version"":" & Json(fso.GetFileVersion("C:\WINDOWS\SysWOW64\msi.dll")) & "}"
End Function

Function InternetExplorerEvidence()
    Dim result, view, marker
    If LCase(shell.ExpandEnvironmentStrings("%PROCESSOR_ARCHITECTURE%")) <> "amd64" Then Fail "IE8 evidence requires native x64 WSH"
    Set result = CreateObject("Scripting.Dictionary")
    result("native_version") = fso.GetFileVersion(shell.ExpandEnvironmentStrings("%ProgramFiles%\Internet Explorer\iexplore.exe"))
    result("wow64_version") = fso.GetFileVersion(shell.ExpandEnvironmentStrings("%ProgramFiles(x86)%\Internet Explorer\iexplore.exe"))
    result("native_registry_version") = Reg("HKLM\SOFTWARE\Microsoft\Internet Explorer\Version",Null)
    result("wow64_registry_version") = Reg("HKLM\SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Version",Null)
    result("setup_pending") = False
    For Each view In Array("HKLM\SOFTWARE\Microsoft\Internet Explorer\Setup\", "HKLM\SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Setup\")
        For Each marker In Array("IEPendingReboot","InstallStarted")
            ' The original INF writes empty strings, so presence is significant.
            If Not IsEmpty(Reg(view & marker,Empty)) Then result("setup_pending") = True
        Next
    Next
    Set InternetExplorerEvidence = result
End Function

Function InternetExplorerJson()
    Dim evidence
    Set evidence = InternetExplorerEvidence()
    InternetExplorerJson = "{""native_version"":" & Json(evidence("native_version")) & _
        ",""wow64_version"":" & Json(evidence("wow64_version")) & _
        ",""native_registry_version"":" & Json(evidence("native_registry_version")) & _
        ",""wow64_registry_version"":" & Json(evidence("wow64_registry_version")) & _
        ",""setup_pending"":" & WuBool(evidence("setup_pending")) & "}"
End Function

Function InternetExplorerComplete(evidence, exactBaseline)
    Dim name, actual
    InternetExplorerComplete = False
    If Not evidence.Exists("setup_pending") Then Exit Function
    If VarType(evidence("setup_pending")) <> vbBoolean Then Exit Function
    If evidence("setup_pending") Then Exit Function
    For Each name In Array("native_version","wow64_version","native_registry_version","wow64_registry_version")
        If Not evidence.Exists(name) Then Exit Function
        actual = evidence(name)
        If VarType(actual) <> vbString Then Exit Function
        If Left(actual,2) <> "8." Then Exit Function
        If Not VersionAtLeast(actual,"8.0.6001.18702") Then Exit Function
        If exactBaseline And actual <> "8.0.6001.18702" Then Exit Function
    Next
    InternetExplorerComplete = True
End Function

Function InternetExplorerReady()
    InternetExplorerReady = InternetExplorerComplete(InternetExplorerEvidence(),False)
End Function

Sub WaitInternetExplorerSetup(deadline)
    Dim evidence
    Do
        If Now >= deadline Then Err.Raise vbObjectError+217, , "IE8 post-reboot setup exceeded its bounded deadline"
        Set evidence = InternetExplorerEvidence()
        If Now < deadline And InternetExplorerComplete(evidence,True) Then Exit Sub
        WScript.Sleep 1000
    Loop
End Sub

Sub Inventory()
    Dim os, row, fixes, separator, text, service, signedDrivers, activation, count, qga, info, kernel, regional, pending, wu, r2, driverSetup, driverVerification, r2Payload
    r2Payload = R2PayloadEvidenceJson()
    driverSetup = DriverEvidenceJson()
    driverVerification = DriverVerificationJson()
    r2 = R2EvidenceJson()
    fixes = "[" : separator = ""
    For Each row In wmi.ExecQuery("SELECT HotFixID FROM Win32_QuickFixEngineering")
        If Not IsNull(row.HotFixID) Then
            fixes = fixes & separator & Json(row.HotFixID) : separator = ","
        End If
    Next
    fixes = fixes & "]"
    count = 0 : activation = ""
    For Each row In wmi.ExecQuery("SELECT RemainingEvaluationPeriod,ActivationRequired,RemainingGracePeriod FROM Win32_WindowsProductActivation")
        count = count+1
        activation = ",""remaining_evaluation_period"":" & NumberJson(row.RemainingEvaluationPeriod) & ",""activation_required"":" & NumberJson(row.ActivationRequired) & ",""remaining_grace_period"":" & NumberJson(row.RemainingGracePeriod)
    Next
    activation = "{""instances"":" & count & activation & "}"
    count = 0 : qga = ""
    For Each service In wmi.ExecQuery("SELECT State,StartMode,PathName FROM Win32_Service WHERE Name='QEMU-GA'")
        count = count+1
        qga = ",""state"":" & Json(service.State) & ",""start_mode"":" & Json(service.StartMode) & ",""path"":" & Json(service.PathName)
    Next
    qga = "{""instances"":" & count & qga & "}"
    signedDrivers = SignedSerialDriversJson()
    Set info = CreateObject("Microsoft.Update.SystemInfo")
    pending = "{""wua"":" & WuBool(info.RebootRequired) & ",""pending_file_rename"":" & WuBool(PendingFileRename()) & ",""update_exe_volatile"":" & NumberJson(Reg("HKLM\SOFTWARE\Microsoft\Updates\UpdateExeVolatile",0)) & ",""system_setup"":" & NumberJson(Reg("HKLM\SYSTEM\Setup\SystemSetupInProgress",Null)) & ",""mini_setup"":" & NumberJson(Reg("HKLM\SYSTEM\Setup\MiniSetupInProgress",0)) & "}"
    regional = RegionalJson()
    kernel = shell.ExpandEnvironmentStrings("%WINDIR%\system32\ntoskrnl.exe")
    kernel = "{""file_version"":" & Json(fso.GetFileVersion(kernel)) & ",""sha256"":" & Json(Hash(kernel)) & "}"
    wu = "{""pass"":" & CLng(Value(state,"state.wu_pass","0")) & ",""complete"":" & WuBool(Value(state,"state.wu_complete","0")="1") & ",""clean_scan_boot"":" & Json(Value(state,"state.wu_clean_scan_boot","")) & ",""receipt_sha256"":" & Json(Value(state,"state.wu_receipt_sha256","")) & "}"
    For Each os In wmi.ExecQuery("SELECT Caption,Version,ServicePackMajorVersion,ProductType,LastBootUpTime FROM Win32_OperatingSystem")
        text = "{""schema_version"":1,""profile_id"":""server2003r2"",""acceptance"":false,""stage"":" & Json(Value(state,"state.stage","")) & ",""architecture"":" & Json(shell.ExpandEnvironmentStrings("%PROCESSOR_ARCHITECTURE%")) & ",""caption"":" & Json(os.Caption) & ",""version"":" & Json(os.Version) & ",""service_pack"":" & os.ServicePackMajorVersion & ",""product_type"":" & os.ProductType & ",""boot_time"":" & Json(os.LastBootUpTime) & ",""machine_sid"":" & Json(MachineSid()) & ",""manifest_sha256"":" & Json(Hash(root & "\bootstrap.ini")) & ",""patch_index"":" & CLng(Value(state,"state.patch_index","0")) & ",""patch_count"":" & CLng(config("build.patch_count")) & ",""hotfix_ids"":" & fixes & ",""windows_installer"":" & WindowsInstallerJson() & ",""internet_explorer"":" & InternetExplorerJson() & ",""r2"":" & r2 & ",""driver_setup"":" & driverSetup & ",""r2_payload"":" & r2Payload & ",""driver_verification"":" & driverVerification & ",""kernel"":" & kernel & ",""activation"":" & activation & ",""regional"":" & regional & ",""pending_reboot"":" & pending & ",""qga"":" & qga & ",""signed_vioserial"":" & signedDrivers & ",""windows_update"":" & wu & ",""cleanup"":" & CleanupJson() & "}"
        WriteText root & "\inventory.json", text
        WScript.StdOut.WriteLine text
        Exit Sub
    Next
    Fail "Operating system evidence is unavailable"
End Sub

Sub Seal()
    Dim approval, code
    If Value(state,"state.stage","") <> "ready" Or CLng(Value(state,"state.patch_index","0")) <> CLng(config("build.patch_count")) Then Fail "Declared patch stages are incomplete"
    If Value(state,"state.wu_complete","0") <> "1" Or Value(state,"state.wu_clean_scan_boot","") <> BootTime() Then Fail "A successful clean Windows Update scan on this boot is required"
    If Not fso.FileExists(root & "\windows-update.json") Then Fail "Final Windows Update evidence is missing"
    If Hash(root & "\windows-update.json") <> Value(state,"state.wu_receipt_sha256","") Then Fail "Final Windows Update evidence changed"
    ' Only the host's complete NT5 audit may authorize this stage. Inventory is
    ' deliberately not an audit pass, and no approval is generated by this code.
    Set approval = ReadIni(root & "\private\seal-approval.ini")
    If Value(approval,"audit.passed","") <> "true" Then Fail "Host audit has not passed"
    If Value(approval,"audit.manifest_sha256","") <> Hash(root & "\bootstrap.ini") Then Fail "Host audit manifest differs"
    If Value(approval,"audit.inventory_sha256","") <> Hash(root & "\inventory.json") Then Fail "Host audit inventory differs"
    If Value(approval,"audit.audit_sha256","") <> Hash(root & "\audit.json") Then Fail "Host audit receipt differs"
    If Value(approval,"audit.machine_sid","") <> MachineSid() Then Fail "Host audit machine identity differs"
    If Value(approval,"audit.boot_time","") <> BootTime() Then Fail "Host audit boot identity differs"
    VerifyPayload
    If fso.FolderExists("C:\Sysprep") Then Fail "Sysprep staging directory already exists"
    fso.CreateFolder "C:\Sysprep"
    fso.CopyFile root & "\sysprep\*", "C:\Sysprep\", False
    fso.CopyFile root & "\private\Sysprep.inf", "C:\Sysprep\Sysprep.inf", False
    state("state.source_sid") = MachineSid()
    state("state.source_boot") = BootTime()
    state("state.source_audit_sha256") = Hash(root & "\audit.json")
    SaveState "sealed"
    Receipt "seal-request", ",""host_audit_passed"":true,""sysprep_completion_verified"":false,""requires_fresh_clone_proof"":true,""source_sid"":" & Json(MachineSid()) & ",""source_boot"":" & Json(BootTime()) & ",""source_audit_sha256"":" & Json(state("state.source_audit_sha256"))
    fso.DeleteFile root & "\private\Sysprep.inf", True
    If fso.FileExists(lockPath) Then fso.DeleteFile lockPath, True
    ' wait=False confirms process launch only. NT5's supported shutdown can end
    ' the parent before exit collection; only a fresh clone proves resealing.
    code = shell.Run("C:\Sysprep\sysprep.exe -mini -reseal -quiet -forceshutdown", 0, False)
    If code <> 0 Then Fail "Sysprep process could not be launched"
    EmitReceipt False
    WScript.Quit 0
End Sub

Sub DeleteReg(path)
    Dim number
    On Error Resume Next
    shell.RegDelete path
    number = Err.Number : Err.Clear
    On Error GoTo 0
    If number <> 0 And number <> -2147024894 And number <> -2147024893 Then Fail "Temporary registry cleanup failed"
End Sub

Sub FirstBoot()
    Dim attempts, sid, files, path
    For attempts = 1 To 180
        If Reg("HKLM\SYSTEM\Setup\SystemSetupInProgress", 1) = 0 And Reg("HKLM\SYSTEM\Setup\MiniSetupInProgress", 0) = 0 Then Exit For
        WScript.Sleep 10000
    Next
    If attempts > 180 Then Fail "Mini-Setup did not complete within its deadline"
    sid = MachineSid()
    If sid = Value(state,"state.source_sid","") Or BootTime() = Value(state,"state.source_boot","") Then Fail "Clone has not generalized to a new SID and boot"
    shell.RegWrite "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon", "0", "REG_SZ"
    DeleteReg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword"
    DeleteReg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoLogonCount"
    files = Array("C:\Sysprep\Sysprep.inf", "C:\WINDOWS\system32\$winnt$.inf", "C:\WINDOWS\system32\winnt.sif", root & "\private\Sysprep.inf")
    For Each path In files
        If fso.FileExists(path) Then fso.DeleteFile path, True
    Next
    If shell.Run("schtasks.exe /Delete /TN MoxpackNT5Resume /F", 0, True) <> 0 Then Fail "Startup continuation task could not be removed"
    SaveState "first-boot-complete"
    Receipt "first-boot", ",""passed"":true,""machine_sid"":" & Json(sid) & ",""source_sid"":" & Json(state("state.source_sid")) & ",""source_boot"":" & Json(state("state.source_boot")) & ",""source_audit_sha256"":" & Json(state("state.source_audit_sha256")) & ",""system_setup"":" & Reg("HKLM\SYSTEM\Setup\SystemSetupInProgress",1) & ",""mini_setup"":" & Reg("HKLM\SYSTEM\Setup\MiniSetupInProgress",0) & ",""cleanup"":" & CleanupJson()
End Sub
