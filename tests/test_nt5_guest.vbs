Option Explicit
' Run on an isolated Windows test VM with a directory containing the three
' legacy2003 scripts. Exercises real WSH syntax, JSON, WUA callbacks and policy.
Dim fso, shell, wmi, root, config, state, action, lockPath, lastReceiptText, lastReceiptStage, text, stream, tests, nativeHashVerified, manifestDigest
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
Set wmi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
If WScript.Arguments.Count < 1 Or WScript.Arguments.Count > 2 Then WScript.Quit 2
root = WScript.Arguments(0)
Set stream = fso.OpenTextFile(root & "\Bootstrap.vbs",1,False)
text = stream.ReadAll : stream.Close
ExecuteGlobal Mid(text,InStr(text,"Function ReadIni("))
Set stream = fso.OpenTextFile(root & "\WindowsUpdate.vbs",1,False)
ExecuteGlobal stream.ReadAll : stream.Close
Set config = CreateObject("Scripting.Dictionary")
Set state = CreateObject("Scripting.Dictionary")
config("build.public_update_exceptions") = "KB4500331"
config("build.wu_pass_timeout_seconds") = "60"
config("build.hash_tool_path") = "tools\7za.exe"
config("build.hash_tool_sha256") = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
config("build.hash_tool_bytes") = "1328640"
tests = 0
Class WaitFixture
    Public finished, aborts, failStatus
    Private Sub Class_Initialize
        finished = False : aborts = 0 : failStatus = False
    End Sub
    Public Property Get IsCompleted
        If failStatus Then Err.Raise vbObjectError+700, , "Unrecognized fixture COM error"
        IsCompleted = finished
    End Property
    Public Sub RequestAbort
        aborts = aborts+1 : finished = True
    End Sub
End Class
Class FakeSerialDriver
    Public DeviceName, DeviceID, DriverVersion, InfName, IsSigned
End Class
Class FakeSerialEntity
    Public DeviceID, ConfigManagerErrorCode
End Class
Class FakeSerialWmi
    Public driver, entity
    Public Function ExecQuery(query)
        If InStr(query,"Win32_PnPEntity") > 0 Then
            ExecQuery = Array(entity)
        Else
            ExecQuery = Array(driver)
        End If
    End Function
End Class
Dim waitJob
If WScript.Arguments.Count = 2 Then
    If WScript.Arguments(1) = "prelogon-completion" Then
        RequirePreLogonCompletion
        WScript.StdOut.WriteLine "{""passed"":true}"
        WScript.Quit 0
    End If
    If WScript.Arguments(1) = "r2-extract" Then
        Set config = ReadIni(root & "\bootstrap.ini")
        action = "bootstrap"
        EnsureR2Payload
        VerifyPayload
        WScript.StdOut.WriteLine R2PayloadEvidenceJson()
        WScript.Quit 0
    End If
    If Left(WScript.Arguments(1),14) = "driver-health-" Then
        Dim fakeDriver, fakeEntity, driverMode, driverConfig, driverKey
        Set fakeDriver = New FakeSerialDriver
        Set fakeEntity = New FakeSerialEntity
        config("build.driver_hardware_id") = "PCI\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00"
        config("build.driver_version") = "52.73.104.12600"
        Set driverConfig = ReadIni(root & "\driver-health\fixture.ini")
        For Each driverKey In driverConfig.Keys : config(driverKey) = driverConfig(driverKey) : Next
        fakeDriver.DeviceID = config("build.driver_hardware_id") & "\3&123&0&50"
        fakeDriver.DeviceName = "VirtIO Serial Driver"
        fakeDriver.DriverVersion = config("build.driver_version")
        fakeDriver.InfName = "oem0.inf" : fakeDriver.IsSigned = False
        fakeEntity.DeviceID = fakeDriver.DeviceID : fakeEntity.ConfigManagerErrorCode = 0
        driverMode = WScript.Arguments(1)
        If driverMode = "driver-health-error" Then fakeEntity.ConfigManagerErrorCode = 28
        If driverMode = "driver-health-version" Then fakeDriver.DriverVersion = "1.0.0.0"
        If driverMode = "driver-health-wmi-true" Then fakeDriver.IsSigned = True
        If driverMode = "driver-health-wmi-unknown" Then fakeDriver.IsSigned = Null
        If driverMode = "driver-health-inf-path" Then fakeDriver.InfName = "..\vioser.inf"
        If driverMode = "driver-health-inf-bytes" Then WriteText root & "\driver-health\INF\oem0.inf","changed"
        If driverMode = "driver-health-sys-bytes" Then WriteText root & "\driver-health\System32\drivers\vioser.sys","changed"
        If driverMode = "driver-health-source-bytes" Then WriteText root & "\drivers\vioserial\vioser.sys","changed"
        If driverMode = "driver-health-missing" Then fakeEntity.DeviceID = "PCI\OTHER"
        Set wmi = New FakeSerialWmi
        Set wmi.driver = fakeDriver : Set wmi.entity = fakeEntity
        WScript.StdOut.WriteLine SerialDriversJson(root & "\driver-health")
        WScript.Quit 0
    End If
    If WScript.Arguments(1) = "verify-fixture" Then
        Set config = ReadIni(root & "\hash-fixtures.ini")
        text = Now
        VerifyManifestFiles
        WScript.StdOut.WriteLine "{""passed"":true,""file_count"":" & config("build.file_count") & ",""seconds"":" & DateDiff("s",text,Now) & "}"
        WScript.Quit 0
    End If
    If WScript.Arguments(1) = "kernel-hash" Then
        WScript.StdOut.WriteLine Hash(shell.ExpandEnvironmentStrings("%WINDIR%\System32\ntoskrnl.exe"))
        WScript.Quit 0
    End If
    If WScript.Arguments(1) = "hash-failure" Then
        text = Hash(root & "\does-not-exist.fixture")
        WScript.Quit 2
    End If
    If WScript.Arguments(1) = "status" Then
        action = "status"
        state("state.stage") = "sealed"
        lockPath = root & "\private\operation.lock"
        WriteText root & "\bootstrap.ini","[fixture]" & vbCrLf & "test=status"
        Readiness
        WScript.Quit 0
    End If
    If WScript.Arguments(1) = "receipt" Then
        action = "seal"
        WriteText root & "\bootstrap.ini","[fixture]" & vbCrLf & "test=receipt"
        Receipt "seal-request", ",""host_audit_passed"":true,""sysprep_completion_verified"":false"
        EmitReceipt False
        WScript.Quit 0
    End If
    If WScript.Arguments(1) <> "timeout" Then WScript.Quit 2
    config("build.wu_pass_timeout_seconds") = "0"
    state("state.wu_pass") = "1"
    action = "windows-update"
    WriteText root & "\bootstrap.ini","[fixture]" & vbCrLf & "test=bounded-timeout"
    Set waitJob = New WaitFixture
    WuAwait waitJob,Now,"fixture"
    WScript.Quit 2
End If

Sub AssertEqual(actual,expected,label)
    If actual <> expected Then WScript.StdErr.WriteLine label & ": " & actual : WScript.Quit 1
    tests = tests+1
End Sub

Sub CheckNativeRegionalReader()
    Dim registry, key, expected, actual, code, expression, matches, missingName, aliasError
    Dim names, types, name, localePresent, missingPresent
    ' Use the real registry provider and WScript.Shell, without creating or
    ' changing locale values. A mock accepting arbitrary root names misses HKU.
    Set registry = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\default:StdRegProv")
    key = ".DEFAULT\Control Panel\International"
    code = registry.GetStringValue(&H80000003,key,"Locale",expected)
    AssertEqual code,0,"native HKEY_USERS culture exists"
    AssertEqual VarType(expected),vbString,"native culture is a registry string"
    AssertEqual Len(expected) > 0,True,"native culture is not empty"
    actual = shell.RegRead("HKEY_USERS\" & key & "\Locale")
    AssertEqual VarType(actual),vbString,"full-root WSH culture is a string"
    AssertEqual actual,expected,"full-root WSH agrees with independent StdRegProv"
    actual = Reg("HKEY_USERS\" & key & "\Locale",Null)
    AssertEqual VarType(actual),vbString,"production registry reader preserves actual culture"
    AssertEqual actual,expected,"production registry reader agrees with StdRegProv"

    ' Execute the same production function Inventory uses, rather than checking
    ' its source text or repeating its path in a mock implementation.
    actual = RegionalJson()
    Set expression = New RegExp
    expression.Pattern = """culture"":(""[0-9A-Fa-f]+""|null)"
    expression.Global = True
    Set matches = expression.Execute(actual)
    AssertEqual matches.Count,1,"production regional JSON has one culture value"
    AssertEqual matches(0).SubMatches(0),Json(expected),"production regional culture matches native registry"

    On Error Resume Next
    actual = shell.RegRead("HKU\" & key & "\Locale")
    aliasError = Err.Number : Err.Clear
    On Error GoTo 0
    AssertEqual aliasError <> 0,True,"WSH does not accept the HKU root abbreviation"
    AssertEqual IsNull(Reg("HKU\" & key & "\Locale",Null)),True,"unsupported root cannot invent a culture"

    missingName = "MoxpackMissingLocale-" & fso.GetTempName
    ' Prove absence using a successful enumeration, without interpreting a
    ' failed provider query as evidence that a value is missing.
    code = registry.EnumValues(&H80000003,key,names,types)
    AssertEqual code,0,"independent provider enumerates the actual locale key"
    AssertEqual IsArray(names),True,"locale enumeration returns explicit value names"
    localePresent = False : missingPresent = False
    For Each name In names
        If StrComp(name,"Locale",vbTextCompare) = 0 Then localePresent = True
        If StrComp(name,missingName,vbTextCompare) = 0 Then missingPresent = True
    Next
    AssertEqual localePresent,True,"enumerated key includes actual Locale value"
    AssertEqual missingPresent,False,"enumeration proves generated test value absent"
    AssertEqual IsNull(Reg("HKEY_USERS\" & key & "\" & missingName,Null)),True,"missing culture evidence stays null"
End Sub

Dim prerequisiteIds, prerequisiteIndex
prerequisiteIds = Array("LegacyUpdate-1.14.1","KB942288-v4","KB3072630","KB944036")
config("build.pre_wu_packages") = Join(prerequisiteIds,",")
config("build.pre_wu_patch_count") = "4"
For prerequisiteIndex = 0 To 3
    config("patch" & prerequisiteIndex & ".id") = prerequisiteIds(prerequisiteIndex)
    config("patch" & prerequisiteIndex & ".reboot_after") = "1"
    config("patch" & prerequisiteIndex & ".kind") = "update-exe"
Next
config("patch0.kind") = "legacy-update"
config("patch3.kind") = "ie8"
For prerequisiteIndex = 0 To 3
    state("state.patch_index") = prerequisiteIndex
    AssertEqual PreWuPackagesComplete(),False,"incomplete prerequisite prefix"
Next
state("state.patch_index") = 4
AssertEqual PreWuPackagesComplete(),True,"completed prerequisite prefix"
config("patch1.reboot_after") = "0"
AssertEqual PreWuPackagesComplete(),False,"prerequisite reboot cannot be omitted"
config("patch1.reboot_after") = "1"
config("patch1.id") = "KB3072630"
AssertEqual PreWuPackagesComplete(),False,"prerequisite order cannot change"
config("patch1.id") = "KB942288-v4"
config("build.pre_wu_patch_count") = "1"
AssertEqual PreWuPackagesComplete(),False,"prerequisite count cannot change"
config("build.pre_wu_patch_count") = "4"
AssertEqual VersionAtLeast("3.1.4000.3959","4.5.6002.23731"),False,"original MSI is below public security baseline"
AssertEqual VersionAtLeast("4.5.6001.22159","4.5.6002.23731"),False,"MSI 4.5 alone is incomplete"
AssertEqual VersionAtLeast("4.5.6002.23731","4.5.6002.23731"),True,"final public MSI baseline"
AssertEqual VersionAtLeast("4.5.6002.23732","4.5.6002.23731"),True,"later MSI revision"
AssertEqual VersionAtLeast("","4.5.6002.23731"),False,"missing MSI version"

Class FakeIeFiles
    Public versions
    Private Sub Class_Initialize
        Set versions = CreateObject("Scripting.Dictionary")
        versions("C:\Program Files\Internet Explorer\iexplore.exe") = "8.0.6001.18702"
        versions("C:\Program Files (x86)\Internet Explorer\iexplore.exe") = "8.0.6001.18702"
    End Sub
    Public Function GetFileVersion(path)
        If Not versions.Exists(path) Then Err.Raise 5, , "Unexpected IE binary path"
        GetFileVersion = versions(path)
    End Function
End Class
Class FakeIeShell
    Public values, pendingReads, reads
    Private Sub Class_Initialize
        Set values = CreateObject("Scripting.Dictionary")
        values("HKLM\SOFTWARE\Microsoft\Internet Explorer\Version") = "8.0.6001.18702"
        values("HKLM\SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Version") = "8.0.6001.18702"
        pendingReads = 0 : reads = 0
    End Sub
    Public Function ExpandEnvironmentStrings(path)
        ExpandEnvironmentStrings = Replace(Replace(Replace(path,"%PROCESSOR_ARCHITECTURE%","AMD64"),"%ProgramFiles%","C:\Program Files"),"%ProgramFiles(x86)%","C:\Program Files (x86)")
    End Function
    Public Function RegRead(path)
        reads = reads+1
        If InStr(path,"\Setup\") > 0 And pendingReads > 0 Then
            pendingReads = pendingReads-1 : RegRead = "" : Exit Function
        End If
        If Not values.Exists(path) Then Err.Raise -2147024894, , "Fixture value is absent"
        RegRead = values(path)
    End Function
End Class
Dim originalFso, originalShell, ieEvidence, ieName, ieValue, ieView, ieMarker, iePath, savedIeValue, ieReads
AssertEqual Ie8InstallerCommand("C:\space path\IE8.exe","KB944036","1"), _
    """C:\space path\IE8.exe"" /quiet /norestart /update-no","fixed IE8 unattended command"
For Each ieValue In Array("KB9999999","")
    On Error Resume Next
    text = Ie8InstallerCommand("C:\IE8.exe",ieValue,"1")
    number = Err.Number : Err.Clear
    On Error GoTo 0
    AssertEqual number,vbObjectError+216,"IE8 kind cannot execute another component"
Next
On Error Resume Next
text = Ie8InstallerCommand("C:\IE8.exe","KB944036","0")
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+216,"IE8 cannot omit its normal reboot"
config("patch3.kind") = "update-exe"
AssertEqual PreWuPackagesComplete(),False,"IE8 requires its dedicated installer"
config("patch3.kind") = "ie8"

Set originalFso = fso : Set originalShell = shell
Set fso = New FakeIeFiles : Set shell = New FakeIeShell
Set ieEvidence = InternetExplorerEvidence()
AssertEqual InternetExplorerComplete(ieEvidence,True),True,"actual dual-view IE8 baseline"
AssertEqual InternetExplorerReady(),True,"complete IE8 is ready for WUA"
AssertEqual InStr(InternetExplorerJson(),"""setup_pending"":false") > 0,True,"IE setup completion is explicit Boolean evidence"
For Each ieName In Array("native_version","wow64_version","native_registry_version","wow64_registry_version")
    For Each ieValue In Array(Null,"","8.0.bad.18702","7.0.6001.99999","8.0.6001.18701","9.0.0.0",True)
        ieEvidence(ieName) = ieValue
        AssertEqual InternetExplorerComplete(ieEvidence,False),False,"missing, malformed or wrong IE component"
    Next
    ieEvidence(ieName) = "8.0.6001.20000"
    AssertEqual InternetExplorerComplete(ieEvidence,False),True,"later IE8 security version allowed after WUA"
    AssertEqual InternetExplorerComplete(ieEvidence,True),False,"initial IE8 install requires exact pinned baseline"
    ieEvidence.Remove ieName
    AssertEqual InternetExplorerComplete(ieEvidence,False),False,"absent IE component cannot pass"
    ieEvidence(ieName) = "8.0.6001.18702"
Next
For Each ieValue In Array(True,0,"false",Null)
    ieEvidence("setup_pending") = ieValue
    AssertEqual InternetExplorerComplete(ieEvidence,False),False,"setup completion cannot be coerced"
Next
ieEvidence.Remove "setup_pending"
AssertEqual InternetExplorerComplete(ieEvidence,False),False,"setup completion cannot be omitted"
For Each ieView In Array("HKLM\SOFTWARE\Microsoft\Internet Explorer\Setup\", "HKLM\SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Setup\")
    For Each ieMarker In Array("IEPendingReboot","InstallStarted")
        iePath = ieView & ieMarker
        For Each ieValue In Array("",0,False)
            shell.values(iePath) = ieValue
            Set ieEvidence = InternetExplorerEvidence()
            AssertEqual ieEvidence("setup_pending"),True,"any present IE completion marker remains pending"
            AssertEqual InternetExplorerReady(),False,"pending IE setup cannot start WUA"
        Next
        shell.values.Remove iePath
    Next
Next
iePath = "HKLM\SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Version"
shell.values.Remove iePath
AssertEqual InternetExplorerReady(),False,"missing WOW64 registry evidence cannot pass"
shell.values(iePath) = "8.0.6001.18702"
' Simulate spupdsvc clearing its markers after the first polling observation.
shell.pendingReads = 4
WaitInternetExplorerSetup DateAdd("s",10,Now)
AssertEqual shell.pendingReads,0,"resume waits for Microsoft setup completion"
ieReads = shell.reads
On Error Resume Next
WaitInternetExplorerSetup DateAdd("s",-1,Now)
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+217,"expired IE setup deadline remains fatal"
AssertEqual shell.reads,ieReads,"deadline is checked before another IE observation"
fso.versions("C:\Program Files (x86)\Internet Explorer\iexplore.exe") = "7.0.0.0"
On Error Resume Next
WaitInternetExplorerSetup DateAdd("s",1,Now)
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+217,"unfinished IE setup cannot wait without a bound"
Set fso = originalFso : Set shell = originalShell

Class FakeIdentity
    Public UpdateID, RevisionNumber
End Class
Class FakeCategory
    Public Name, CategoryID
End Class
Class FakeUpdate
    Public Categories, KBArticleIDs, Title, LastDeploymentChangeTime, Identity, IsHidden, EulaAccepted, InstallationBehavior
End Class
Class FakeInstallationBehavior
    Public CanRequestUserInput, Impact
End Class
Class FakeInstaller
    Public ignoreQuiet, ignoreSourcePrompts
    Private quiet, prompts
    Private Sub Class_Initialize
        ignoreQuiet = False : ignoreSourcePrompts = False
        quiet = False : prompts = True
    End Sub
    Public Property Let ForceQuiet(value)
        If Not ignoreQuiet Then quiet = value
    End Property
    Public Property Get ForceQuiet
        ForceQuiet = quiet
    End Property
    Public Property Let AllowSourcePrompts(value)
        If Not ignoreSourcePrompts Then prompts = value
    End Property
    Public Property Get AllowSourcePrompts
        AllowSourcePrompts = prompts
    End Property
End Class
Class FakeResult
    Public ResultCode, HResult, Item
    Public Function GetUpdateResult(index)
        Set GetUpdateResult = Item
    End Function
End Class
Class FakeUpdates
    Public Count
End Class
Class FakeDwordRegistry
    Public names, types, value, result
    Private Sub Class_Initialize
        names = Array("Installed") : types = Array(4) : value = 0 : result = 0
    End Sub
    Public Function EnumValues(hive,key,ByRef foundNames,ByRef foundTypes)
        foundNames = names : foundTypes = types : EnumValues = result
    End Function
    Public Function GetDWORDValue(hive,key,name,ByRef foundValue)
        foundValue = value : GetDWORDValue = result
    End Function
End Class
Dim registry, invalid
Set registry = New FakeDwordRegistry
AssertEqual RequiredDword(registry,"fixture","Installed"),0,"explicit DWORD zero is measurable"
registry.types = Array(1)
On Error Resume Next
text = RequiredDword(registry,"fixture","Installed")
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+221,"string zero is not DWORD evidence"
registry.types = Array(4) : registry.names = Array("Other")
On Error Resume Next
text = RequiredDword(registry,"fixture","Installed")
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+222,"absent marker cannot become zero"
registry.result = 5
On Error Resume Next
text = RequiredDword(registry,"fixture","Installed")
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+220,"registry query error stays fatal"
AssertEqual ParseR2Metric("{""schema_version"":1,""sm_serverr2"":3959}"),3959,"documented R2 metric"
For Each invalid In Array("{""schema_version"":1,""sm_serverr2"":0}","{""schema_version"":1,""sm_serverr2"":2147483648}")
    On Error Resume Next
    text = ParseR2Metric(invalid)
    number = Err.Number : Err.Clear
    On Error GoTo 0
    AssertEqual number,vbObjectError+225,"missing or invalid native R2 metric"
Next
For Each invalid In Array("{}","{""schema_version"":1,""sm_serverr2"":true}","{""schema_version"":1,""sm_serverr2"":-1}")
    On Error Resume Next
    text = ParseR2Metric(invalid)
    number = Err.Number : Err.Clear
    On Error GoTo 0
    AssertEqual number,vbObjectError+224,"malformed native R2 output"
Next

Dim update, identity, category, result, perUpdate, collection, number, decision, behavior, installer, policy, mode
Set update = New FakeUpdate
Set identity = New FakeIdentity
identity.UpdateID = "00000000-0000-0000-0000-000000000001" : identity.RevisionNumber = 3
Set update.Identity = identity
update.Categories = Array() : update.KBArticleIDs = Array("1234567")
update.IsHidden = False : update.EulaAccepted = False
Set behavior = New FakeInstallationBehavior
behavior.CanRequestUserInput = True : behavior.Impact = 0
Set update.InstallationBehavior = behavior
update.Title = "2015-07 Security Update (KB1234567)"
update.LastDeploymentChangeTime = DateSerial(2026,1,1)
AssertEqual WuDisposition(update),"include:ordinary_public_release_month","republished ordinary update"
AssertEqual InStr(WuUpdateJson(update,WuDisposition(update)),"""can_request_user_input"":true") > 0,True,"offer preserves possible user-input flag"
update.Title = "2017-01 Security Update (KB1234567)"
AssertEqual WuDisposition(update),"exclude:release_month_after_ordinary_public_support","later ordinary update"
update.Title = "Security Update (KB1234567)"
AssertEqual WuDisposition(update),"review:undated_post_eos_public_applicability_requires_review","undated revised update"
update.LastDeploymentChangeTime = DateSerial(2015,7,14)
AssertEqual WuDisposition(update),"include:published_before_end_of_public_support","original cutoff"
update.LastDeploymentChangeTime = DateSerial(2026,1,1)
update.KBArticleIDs = Array("4500331")
AssertEqual WuDisposition(update),"include:explicit_public_package","explicit exception"
update.KBArticleIDs = Array("1234567")
update.Title = "2026-01 Windows Malicious Software Removal Tool x64"
AssertEqual WuDisposition(update),"include:independently_serviced_public_tool_or_definitions","public tool"
update.Title = "2026-01 Definition Update"
AssertEqual WuDisposition(update),"include:independently_serviced_public_tool_or_definitions","public definitions"
update.Title = "Extended Security Updates"
AssertEqual WuDisposition(update),"exclude:extended_security_update_entitlement","ESU excluded"
Set category = New FakeCategory : category.Name = "Upgrades" : category.CategoryID = "other"
update.Categories = Array(category)
AssertEqual WuDisposition(update),"exclude:operating_system_upgrade_not_current_release_patch","upgrade excluded"
AssertEqual Json("a" & vbLf & ChrW(&H2028) & Chr(34) & "\"),Chr(34) & "a\u000A\u2028\" & Chr(34) & "\\" & Chr(34),"ASCII JSON escaping"
AssertEqual Json(Null),"null","null JSON"
AssertEqual WuIso(DateSerial(2015,7,14)),"2015-07-14T00:00:00","ISO date"
AssertEqual Reg("HKLM\SOFTWARE\MoxpackTestMissingValue\Absent","fallback"),"fallback","missing registry value"
On Error Resume Next
CheckNativeRegionalReader
number = Err.Number : Err.Clear
On Error GoTo 0
' Some WSH failures can otherwise leave cscript with exit zero. Propagate an
' actual provider/runtime failure explicitly instead of silently skipping it.
AssertEqual number,0,"native regional reader completed without a runtime error"
Set installer = New FakeInstaller
policy = WuConfigureInstaller(installer)
AssertEqual policy,"{""force_quiet"":true,""allow_source_prompts"":false}","verified quiet installer settings"
AssertEqual WuInstallerPolicyJson(installer),policy,"installer policy retained before installation"
For Each mode In Array("quiet","source")
    Set installer = New FakeInstaller
    If mode = "quiet" Then installer.ignoreQuiet = True Else installer.ignoreSourcePrompts = True
    On Error Resume Next
    text = WuConfigureInstaller(installer)
    number = Err.Number : Err.Clear
    On Error GoTo 0
    AssertEqual number,vbObjectError+215,"ignored quiet-policy setting is fatal"
Next
Set installer = New FakeInstaller
installer.ForceQuiet = "true" : installer.AllowSourcePrompts = False
On Error Resume Next
text = WuInstallerPolicyJson(installer)
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+214,"string readback is not Boolean policy evidence"
On Error Resume Next
text = WuConfigureInstaller(update)
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,438,"missing installer API is fatal"
Set result = New FakeResult : Set perUpdate = New FakeResult : Set collection = New FakeUpdates
result.ResultCode = 2 : result.HResult = 0 : perUpdate.ResultCode = 2 : perUpdate.HResult = 0
Set result.Item = perUpdate : collection.Count = 1
WuRequireSuccess result,collection,"fixture"
tests = tests+1
perUpdate.ResultCode = 3
On Error Resume Next
WuRequireSuccess result,collection,"fixture"
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+211,"partial per-update result is fatal"
perUpdate.ResultCode = 2 : result.HResult = -1
On Error Resume Next
WuRequireSuccess result,collection,"fixture"
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+210,"nonzero overall HRESULT is fatal"

Set waitJob = New WaitFixture
waitJob.finished = True
WuAwait waitJob,Now,"fixture"
AssertEqual waitJob.aborts,0,"completed job is not aborted"
waitJob.failStatus = True
On Error Resume Next
WuAwait waitJob,Now,"fixture"
number = Err.Number : Err.Clear
On Error GoTo 0
AssertEqual number,vbObjectError+700,"unrecognized COM failure is propagated"
AssertEqual waitJob.aborts,0,"unrecognized COM failure is not retried"

WriteText root & "\hash-fixture.txt","abc"
AssertEqual Hash(root & "\hash-fixture.txt"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","native hash process and CRLF"

' Native BeginSearch accepts the production callback; use only the offline cache.
Dim session, searcher, callback, job, started
Set session = CreateObject("Microsoft.Update.Session")
Set installer = session.CreateUpdateInstaller
AssertEqual WuConfigureInstaller(installer),policy,"native installer supports quiet policy without installing"
Set installer = Nothing
Set searcher = session.CreateUpdateSearcher
searcher.Online = False
Set callback = New MoxpackWuCallback
Set job = searcher.BeginSearch("IsInstalled=1 and UpdateID='00000000-0000-0000-0000-000000000000'",callback,Empty)
started = Now
Do Until job.IsCompleted
    If DateDiff("s",started,Now) > 60 Then job.RequestAbort : WScript.Quit 1
    WScript.Sleep 100
Loop
Set result = Nothing
On Error Resume Next
Err.Clear
Set result = searcher.EndSearch(job)
number = Err.Number : Err.Clear
On Error GoTo 0
If number = 0 Then
    AssertEqual (result Is Nothing),False,"successful native EndSearch returns a result"
    AssertEqual result.ResultCode,2,"native asynchronous WUA search"
ElseIf number = &H80248014 Then
    ' A fresh CI image may lack this offline service in its WUA data store.
    ' This proves the completed failed-job path, not a successful update scan.
    AssertEqual job.IsCompleted,True,"unknown offline service still completes the native job"
    AssertEqual (result Is Nothing),True,"failed native EndSearch cannot retain an earlier result"
    WScript.StdOut.WriteLine "Native offline failed-job path tested: WU_E_DS_UNKNOWNSERVICE (0x80248014); search did not succeed"
Else
    WScript.StdErr.WriteLine "Native asynchronous WUA EndSearch failed: 0x" & Right("00000000" & Hex(number),8)
    WScript.Quit 1
End If
WScript.StdOut.WriteLine "NT5 guest helper checks passed: " & tests
