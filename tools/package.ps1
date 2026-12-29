# Run from Developer PowerShell with the .NET Framework 4.8 developer pack.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    & msbuild "$root\src\BTester.csproj" /t:Rebuild /p:Configuration=Release
    if ($LASTEXITCODE -ne 0) { throw "MSBuild failed" }
    Copy-Item -LiteralPath "$root\src\bin\Release\BTester.exe" -Destination $stage
    Copy-Item -LiteralPath "$root\LICENSE" -Destination "$stage\LICENSE.txt"
    Get-Content -Encoding UTF8 -LiteralPath "$root\docs\KULLANIM.txt" | Set-Content -Encoding UTF8 "$stage\KULLANIM.txt"
    $zip = "$root\downloads\BTester-Windows-x64.zip"
    Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
    $lines = foreach ($file in $zip,"$stage\BTester.exe") {
        (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($file)
    }
    [IO.File]::WriteAllText("$root\downloads\SHA256SUMS.txt", ($lines -join "`n") + "`n", [Text.Encoding]::ASCII)
} finally { Remove-Item -LiteralPath $stage -Recurse -Force }
