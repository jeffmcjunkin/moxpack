' Loaded by the pinned Bootstrap.vbs. No top-level mutation occurs here.
' WUA asynchronous Automation callbacks require a default DISPID 0 method.
Class MoxpackWuCallback
    Public Default Sub Invoke(ByVal job, ByVal arguments)
    End Sub
End Class

Function WuBool(value)
    If CBool(value) Then WuBool = "true" Else WuBool = "false"
End Function

Function WuIso(value)
    WuIso = Year(value) & "-" & Right("0" & Month(value),2) & "-" & Right("0" & Day(value),2) & "T" & Right("0" & Hour(value),2) & ":" & Right("0" & Minute(value),2) & ":" & Right("0" & Second(value),2)
End Function

Function WuMatches(pattern, text)
    Dim expression
    Set expression = New RegExp
    expression.Pattern = pattern : expression.IgnoreCase = True
    WuMatches = expression.Test(text)
End Function

Function WuDisposition(update)
    Dim category, number, exceptions, expression, matches, month
    For Each category In update.Categories
        If LCase(category.Name) = "upgrades" Or LCase(category.CategoryID) = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5" Then
            WuDisposition = "exclude:operating_system_upgrade_not_current_release_patch" : Exit Function
        End If
    Next
    exceptions = "," & config("build.public_update_exceptions") & ","
    For Each number In update.KBArticleIDs
        If InStr(1,exceptions,",KB" & Replace(UCase(CStr(number)),"KB","") & ",",vbTextCompare) > 0 Then
            WuDisposition = "include:explicit_public_package" : Exit Function
        End If
    Next
    If WuMatches("Extended Security Updates|\bESU\b",update.Title) Then
        WuDisposition = "exclude:extended_security_update_entitlement" : Exit Function
    End If
    If WuMatches("Security Intelligence|Definition Update|Malicious Software Removal Tool",update.Title) Then
        WuDisposition = "include:independently_serviced_public_tool_or_definitions" : Exit Function
    End If
    Set expression = New RegExp
    expression.Pattern = "^(20\d{2})-(0[1-9]|1[0-2])\b"
    Set matches = expression.Execute(update.Title)
    If matches.Count = 1 Then
        month = matches(0).SubMatches(0) & "-" & matches(0).SubMatches(1)
        If month <= "2015-07" Then
            WuDisposition = "include:ordinary_public_release_month"
        Else
            WuDisposition = "exclude:release_month_after_ordinary_public_support"
        End If
        Exit Function
    End If
    ' WUA supplies this DATE in UTC; do not apply the local timezone twice.
    If update.LastDeploymentChangeTime < DateSerial(2015,7,15) Then
        WuDisposition = "include:published_before_end_of_public_support"
    Else
        WuDisposition = "review:undated_post_eos_public_applicability_requires_review"
    End If
End Function

Function WuUpdateJson(update, decision)
    Dim kb, kbs, separator
    kbs = "[" : separator = ""
    For Each kb In update.KBArticleIDs
        kbs = kbs & separator & Json("KB" & Replace(UCase(CStr(kb)),"KB","")) : separator = ","
    Next
    WuUpdateJson = "{""update_id"":" & Json(update.Identity.UpdateID) & ",""revision"":" & update.Identity.RevisionNumber & ",""title"":" & Json(update.Title) & ",""kbs"":" & kbs & "],""last_deployment_change_time"":" & Json(WuIso(update.LastDeploymentChangeTime) & "Z") & ",""decision"":" & Json(Split(decision,":")(0)) & ",""reason"":" & Json(Split(decision,":")(1)) & ",""is_hidden"":" & WuBool(update.IsHidden) & ",""eula_accepted"":" & WuBool(update.EulaAccepted) & ",""can_request_user_input"":" & WuBool(update.InstallationBehavior.CanRequestUserInput) & ",""installation_impact"":" & update.InstallationBehavior.Impact & "}"
End Function

Function WuInstallerPolicyJson(installer)
    If VarType(installer.ForceQuiet) <> vbBoolean Or VarType(installer.AllowSourcePrompts) <> vbBoolean Then
        Err.Raise vbObjectError+214, , "Windows Update installer lacks Boolean unattended-policy evidence"
    End If
    If Not installer.ForceQuiet Or installer.AllowSourcePrompts Then
        Err.Raise vbObjectError+215, , "Windows Update installer did not retain its unattended policy"
    End If
    WuInstallerPolicyJson = "{""force_quiet"":true,""allow_source_prompts"":false}"
End Function

Function WuConfigureInstaller(installer)
    ' IUpdateInstaller2 supports Server 2003. An update that cannot run quietly
    ' fails with WU_E_UH_DOESNOTSUPPORTACTION; it must not open interactive UI.
    installer.ForceQuiet = True
    installer.AllowSourcePrompts = False
    WuConfigureInstaller = WuInstallerPolicyJson(installer)
End Function

Sub WuAwait(job, started, phase)
    Dim elapsed, abortStarted, abortError
    Do Until job.IsCompleted
        elapsed = DateDiff("s",started,Now)
        If elapsed < 0 Or elapsed >= CLng(config("build.wu_pass_timeout_seconds")) Then
            On Error Resume Next
            job.RequestAbort
            abortError = Err.Number : Err.Clear
            On Error GoTo 0
            abortStarted = Now
            Do Until job.IsCompleted Or DateDiff("s",abortStarted,Now) >= 30
                WScript.Sleep 500
            Loop
            Receipt "windows-update-pass-" & state("state.wu_pass"), ",""passed"":false,""complete"":false,""phase"":" & Json(phase) & ",""failure"":""deadline_exceeded"",""abort_hresult"":" & abortError & ",""job_completed_after_abort"":" & WuBool(job.IsCompleted)
            WScript.StdOut.WriteLine lastReceiptText
            Fail "Windows Update exceeded its original pass deadline; operation will not be replayed"
        End If
        WScript.Sleep 500
    Loop
End Sub

Function WuResults(result, updates)
    Dim i, item, text, separator
    text = "[" : separator = ""
    For i = 0 To updates.Count-1
        Set item = result.GetUpdateResult(i)
        text = text & separator & "{""update_id"":" & Json(updates(i).Identity.UpdateID) & ",""revision"":" & updates(i).Identity.RevisionNumber & ",""result_code"":" & item.ResultCode & ",""hresult"":" & item.HResult & "}"
        separator = ","
    Next
    WuResults = text & "]"
End Function

Sub WuRequireSuccess(result, updates, phase)
    Dim i, item
    If result.ResultCode <> 2 Or result.HResult <> 0 Then Err.Raise vbObjectError+210, , "Windows Update " & phase & " did not completely succeed"
    For i = 0 To updates.Count-1
        Set item = result.GetUpdateResult(i)
        If item.ResultCode <> 2 Or item.HResult <> 0 Then Err.Raise vbObjectError+211, , "An individual Windows Update " & phase & " failed"
    Next
End Sub

Function WuHistory(searcher, before)
    Dim count, rows, row, text, separator
    count = searcher.GetTotalHistoryCount
    If count < before Then Err.Raise vbObjectError+212, , "Windows Update history unexpectedly shrank"
    If count-before > 1000 Then Err.Raise vbObjectError+213, , "Windows Update history exceeded its evidence bound"
    text = "[" : separator = ""
    If count > before Then
        Set rows = searcher.QueryHistory(0,count-before)
        For Each row In rows
            text = text & separator & "{""update_id"":" & Json(row.UpdateIdentity.UpdateID) & ",""revision"":" & row.UpdateIdentity.RevisionNumber & ",""title"":" & Json(row.Title) & ",""date"":" & Json(WuIso(row.Date) & "Z") & ",""operation"":" & row.Operation & ",""result_code"":" & row.ResultCode & ",""hresult"":" & row.HResult & "}"
            separator = ","
        Next
    End If
    WuHistory = text & "]"
End Function

Sub WindowsUpdate()
    Dim number, description
    If Value(state,"state.stage","") <> "ready" Then Fail "Guest is not ready for Windows Update"
    If Not PreWuPackagesComplete() Then Fail "The pinned pre-WUA prerequisite chain has not completed"
    If Not VersionAtLeast(fso.GetFileVersion("C:\WINDOWS\System32\msi.dll"),"4.5.6002.23731") Or _
       Not VersionAtLeast(fso.GetFileVersion("C:\WINDOWS\SysWOW64\msi.dll"),"4.5.6002.23731") Then
        Fail "Windows Installer prerequisite binaries have not reached the required version"
    End If
    If Not InternetExplorerReady() Then Fail "IE8 prerequisite binaries and registry versions are incomplete"
    VerifyPayload
    On Error Resume Next
    RunWindowsUpdatePass
    number = Err.Number : description = Err.Description
    On Error GoTo 0
    If number <> 0 Then
        Receipt "windows-update-failure-" & Value(state,"state.wu_pass","0"), ",""passed"":false,""complete"":false,""phase"":" & Json(Value(state,"state.wu_phase","initializing")) & ",""hresult"":" & number & ",""failure"":" & Json(description)
        WScript.StdOut.WriteLine lastReceiptText
        Fail "Windows Update failed; evidence was retained and the operation will not be replayed"
    End If
End Sub

Function PreWuPackagesComplete()
    Dim ids, i, kind
    PreWuPackagesComplete = False
    If Value(config,"build.pre_wu_packages","") <> "LegacyUpdate-1.14.1,KB942288-v4,KB3072630,KB944036" Then Exit Function
    ids = Split(config("build.pre_wu_packages"),",")
    If Value(config,"build.pre_wu_patch_count","") <> CStr(UBound(ids)+1) Then Exit Function
    For i = 0 To UBound(ids)
        kind = "update-exe"
        If i = 0 Then kind = "legacy-update"
        If i = 3 Then kind = "ie8"
        If Value(config,"patch" & i & ".id","") <> ids(i) Or _
           Value(config,"patch" & i & ".kind","") <> kind Or _
           Value(config,"patch" & i & ".reboot_after","") <> "1" Then Exit Function
    Next
    PreWuPackagesComplete = (CLng(Value(state,"state.patch_index","0")) >= UBound(ids)+1)
End Function

Function VersionAtLeast(actual, minimum)
    Dim actualParts, minimumParts, i
    VersionAtLeast = False
    If Not WuMatches("^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$",actual) Then Exit Function
    actualParts = Split(actual,".") : minimumParts = Split(minimum,".")
    For i = 0 To 3
        If CLng(actualParts(i)) < CLng(minimumParts(i)) Then Exit Function
        If CLng(actualParts(i)) > CLng(minimumParts(i)) Then VersionAtLeast = True : Exit Function
    Next
    VersionAtLeast = True
End Function

Sub RunWindowsUpdatePass()
    Dim pass, started, session, searcher, callback, progress, job, result, updates, update, decision
    Dim offers, separator, review, fields, downloads, installer, installerPolicy, before, installed, reboot, info, selected, exclusive
    pass = CLng(Value(state,"state.wu_pass","0"))+1
    If pass > CLng(config("build.wu_max_passes")) Then Err.Raise vbObjectError+201, , "Windows Update pass limit exceeded"
    started = Now
    state("state.wu_pass") = pass
    state("state.wu_complete") = "0"
    state("state.wu_clean_scan_boot") = ""
    state("state.wu_phase") = "search"
    SaveState "windows-update-running"
    Set session = CreateObject("Microsoft.Update.Session")
    session.ClientApplicationID = "Moxpack NT5 public update audit"
    Set installer = session.CreateUpdateInstaller
    installerPolicy = WuConfigureInstaller(installer)
    Set searcher = session.CreateUpdateSearcher
    searcher.Online = True
    Set callback = New MoxpackWuCallback
    Set progress = New MoxpackWuCallback
    Set job = searcher.BeginSearch("IsInstalled=0 and Type='Software'",callback,Empty)
    WuAwait job,started,"search"
    Set result = searcher.EndSearch(job)
    fields = ",""pass"":" & pass & ",""source"":{""online"":true,""server_selection"":" & searcher.ServerSelection & ",""service_id"":" & Json(searcher.ServiceID) & ",""wu_server"":" & Json(Reg("HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\WUServer","")) & "},""search_result"":" & result.ResultCode & ",""installer_policy"":" & installerPolicy
    Receipt "windows-update-pass-" & pass, fields & ",""phase"":""search"",""passed"":false,""complete"":false"
    If result.ResultCode <> 2 Then Err.Raise vbObjectError+202, , "Windows Update search did not completely succeed"
    If result.Updates.Count > 1000 Then Err.Raise vbObjectError+203, , "Windows Update offer count exceeded its evidence bound"
    Set updates = CreateObject("Microsoft.Update.UpdateColl")
    offers = "[" : selected = "[" : separator = "" : review = False
    For Each update In result.Updates
        decision = WuDisposition(update)
        offers = offers & separator & WuUpdateJson(update,decision) : separator = ","
        If Left(decision,7) = "review:" Then review = True
        If Left(decision,8) = "include:" Then
            If update.IsHidden Then review = True
            If updates.Count > 0 Then selected = selected & ","
            selected = selected & Json(update.Identity.UpdateID)
            updates.Add update
        End If
    Next
    ' WUA requires exclusive packages to be installed alone. Defer the other
    ' recorded offers to the next complete pass rather than dropping them.
    Set exclusive = Nothing
    For Each update In updates
        If update.InstallationBehavior.Impact = 2 Then
            Set exclusive = update
            Exit For
        End If
    Next
    If Not exclusive Is Nothing Then
        Set updates = CreateObject("Microsoft.Update.UpdateColl")
        updates.Add exclusive
        selected = "[" & Json(exclusive.Identity.UpdateID)
    End If
    fields = fields & ",""offers"":" & offers & "],""selected"":" & selected & "],""selected_count"":" & updates.Count
    If exclusive Is Nothing Then
        fields = fields & ",""exclusive_update_id"":null"
    Else
        fields = fields & ",""exclusive_update_id"":" & Json(exclusive.Identity.UpdateID)
    End If
    Receipt "windows-update-pass-" & pass, fields & ",""phase"":""classified"",""passed"":false,""complete"":false,""requires_review"":" & WuBool(review)
    If review Then Err.Raise vbObjectError+204, , "An offered update requires public applicability or hidden-update review"
    Set info = CreateObject("Microsoft.Update.SystemInfo")
    If updates.Count = 0 Then
        If info.RebootRequired Or PendingFileRename() Or CLng(Reg("HKLM\SOFTWARE\Microsoft\Updates\UpdateExeVolatile",0)) <> 0 Then
            fields = fields & ",""passed"":true,""complete"":false,""reboot_required"":true,""download_results"":[],""install_results"":[],""history"":[]"
            Receipt "windows-update-pass-" & pass, fields
            NormalReboot "windows-update-reboot"
        End If
        state("state.wu_complete") = "1"
        state("state.wu_clean_scan_boot") = BootTime()
        Receipt "windows-update-pass-" & pass, fields & ",""passed"":true,""complete"":true,""reboot_required"":false,""clean_scan_boot"":" & Json(BootTime()) & ",""download_results"":[],""install_results"":[],""history"":[]"
        WriteText root & "\windows-update.json",lastReceiptText
        state("state.wu_receipt_sha256") = Hash(root & "\windows-update.json")
        SaveState "ready"
        Exit Sub
    End If
    For Each update In updates
        If Not update.EulaAccepted Then update.AcceptEula
        If Not update.EulaAccepted Then Err.Raise vbObjectError+207, , "An update EULA was not accepted"
    Next
    state("state.wu_phase") = "download" : SaveState "windows-update-running"
    Set downloads = session.CreateUpdateDownloader
    downloads.Updates = updates
    Set job = downloads.BeginDownload(progress,callback,Empty)
    WuAwait job,started,"download"
    Set result = downloads.EndDownload(job)
    fields = fields & ",""download_result"":" & result.ResultCode & ",""download_hresult"":" & result.HResult & ",""download_results"":" & WuResults(result,updates)
    Receipt "windows-update-pass-" & pass, fields & ",""phase"":""download"",""passed"":false,""complete"":false"
    WuRequireSuccess result,updates,"download"
    For Each update In updates
        If Not update.IsDownloaded Then Err.Raise vbObjectError+205, , "An update payload was not downloaded"
    Next
    If installer.IsBusy Then Err.Raise vbObjectError+206, , "Another update installation is busy"
    If installer.RebootRequiredBeforeInstallation Then
        Receipt "windows-update-pass-" & pass, fields & ",""passed"":true,""complete"":false,""reboot_required"":true,""install_results"":[],""history"":[]"
        NormalReboot "windows-update-reboot"
    End If
    before = searcher.GetTotalHistoryCount
    state("state.wu_phase") = "install" : SaveState "windows-update-running"
    installer.Updates = updates
    If WuInstallerPolicyJson(installer) <> installerPolicy Then Err.Raise vbObjectError+216, , "Windows Update unattended policy changed before installation"
    Set job = installer.BeginInstall(progress,callback,Empty)
    WuAwait job,started,"install"
    Set installed = installer.EndInstall(job)
    reboot = installed.RebootRequired Or info.RebootRequired
    fields = fields & ",""install_result"":" & installed.ResultCode & ",""install_hresult"":" & installed.HResult & ",""install_results"":" & WuResults(installed,updates) & ",""history"":" & WuHistory(searcher,before) & ",""reboot_required"":" & WuBool(reboot)
    Receipt "windows-update-pass-" & pass, fields & ",""phase"":""install"",""passed"":false,""complete"":false"
    WuRequireSuccess installed,updates,"installation"
    Receipt "windows-update-pass-" & pass, fields & ",""passed"":true,""complete"":false"
    WriteText root & "\windows-update.json",lastReceiptText
    state("state.wu_receipt_sha256") = Hash(root & "\windows-update.json")
    If reboot Then NormalReboot "windows-update-reboot"
    SaveState "ready"
End Sub
