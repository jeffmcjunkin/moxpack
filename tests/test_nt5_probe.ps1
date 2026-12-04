param([Parameter(Mandatory=$true)][string]$ProbePath)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class NativeR2Metric {
    [DllImport("user32.dll", ExactSpelling=true)]
    public static extern int GetSystemMetrics(int index);
}
'@
$output = @(& $ProbePath)
if ($LASTEXITCODE -ne 0 -or $output.Count -ne 1) { throw 'R2 probe did not return one successful result' }
$result = $output[0] | ConvertFrom-Json
if ($result.schema_version -ne 1 -or $result.sm_serverr2 -isnot [long] -and $result.sm_serverr2 -isnot [int] -or
    $result.sm_serverr2 -ne [NativeR2Metric]::GetSystemMetrics(89)) {
    throw 'R2 probe differs from the independent native system-metric call'
}
if ([Environment]::OSVersion.Version.Major -ge 6 -and $result.sm_serverr2 -ne 0) {
    throw 'Modern Windows must not be reported as Server 2003 R2'
}
Write-Output ('Native R2 probe checked: ' + $result.sm_serverr2)
