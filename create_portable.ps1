# BE6500 RN02 1.0.64 - portable Windows builder 0.1.39.90 Diagnostic RC
# Build computer: Windows 10/11 x64 and Internet access. No router access here.
# This version deliberately NEVER starts the python.org Windows installer.
# It uses a checksum-pinned uv executable and an isolated uv-managed Python.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = $PSScriptRoot
Set-Location -LiteralPath $Root

function Header([string] $message) {
    Write-Host ("`n=== " + $message + " ===") -ForegroundColor Cyan
}
function RunChecked([string] $exe, [string[]] $arguments, [string] $step) {
    # PowerShell 5.1 can escalate a native process's non-error stderr into a
    # terminating NativeCommandError when ErrorActionPreference='Stop'.
    # uv normally logs download/install progress to stderr. Preserve the log,
    # but judge success ONLY by the actual process exit code.
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $exe @arguments 2>&1 | ForEach-Object { Write-Host $_.ToString() }
        $status = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $oldPreference }
    if ($status -ne 0) {
        throw ("$step failed; exit code: $status")
    }
}
function Test-BuildPython([string] $exe) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $false }
    # Explicit subprocess avoids PATH, Microsoft Store aliases and PowerShell 5.1
    # treating a native process's stderr as a terminating exception.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '-c "import sys, tkinter; assert sys.version_info[:2] == (3,12) and sys.maxsize > 2**32"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = New-Object System.Diagnostics.Process
    try {
        $proc.StartInfo = $psi
        if (-not $proc.Start()) { return $false }
        if (-not $proc.WaitForExit(20000)) {
            try { $proc.Kill() } catch { }
            return $false
        }
        return ($proc.ExitCode -eq 0)
    }
    catch { return $false }
    finally { $proc.Dispose() }
}

if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'This builder requires 64-bit Windows 10/11.'
}

Header 'BE6500 RN02 1.0.64 - portable Windows build 0.1.39.90 Diagnostic RC'
Write-Host 'No router connection or changes are made during this BUILD.'
Write-Host 'One-time Internet access is needed only on this BUILD computer.'
Write-Host 'FULL UI WITH EMBEDDED V11 - portable folder and ZIP, no private project data.'

# All uv files, Python runtimes, caches, and virtual environments are LOCAL.
$env:UV_PYTHON_INSTALL_DIR = Join-Path $Root '_uv_python'
$env:UV_CACHE_DIR = Join-Path $Root '_uv_cache'
$env:UV_PYTHON_BIN_DIR = Join-Path $Root '_uv_bin'
$env:UV_LINK_MODE = 'copy'
$env:UV_NO_PROGRESS = '1'
$UvDir = Join-Path $Root '_uv_tool'
$UvExe = Join-Path $UvDir 'uv.exe'
$UvZip = Join-Path $Root '_uv-0.13.7-win64.zip'
$ExpectedUvSHA256 = '0CDC5B38FE5A8168ED6A25814F5BA43C21D313DD3187314FCCB37B7CEC46E021'
$Venv = Join-Path $Root '_uv_build_env'
$VenvPython = Join-Path $Venv 'Scripts\python.exe'

# Reuse a previously verified uv.exe only; do not search system PATH.
if (-not (Test-Path -LiteralPath $UvExe -PathType Leaf)) {
    Header 'Preparing self-contained uv build tool (no Python installer)'
    $URLs = @(
        'https://github.com/astral-sh/uv/releases/download/0.13.7/uv-x86_64-pc-windows-msvc.zip',
        'https://releases.astral.sh/github/uv/releases/download/0.13.7/uv-x86_64-pc-windows-msvc.zip'
    )
    if (Test-Path -LiteralPath $UvZip -PathType Leaf) {
        if ((Get-FileHash -LiteralPath $UvZip -Algorithm SHA256).Hash -ne $ExpectedUvSHA256) {
            Remove-Item -LiteralPath $UvZip -Force
        }
    }
    if (-not (Test-Path -LiteralPath $UvZip -PathType Leaf)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $success = $false
        foreach ($url in $URLs) {
            try {
                Write-Host ('Downloading: ' + $url)
                Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile $UvZip -ErrorAction Stop
                $success = $true
                break
            }
            catch {
                Write-Host ('Download source unavailable: ' + $_.Exception.Message) -ForegroundColor Yellow
            }
        }
        if (-not $success) { throw 'Could not download uv from official sources. No Python was installed or changed.' }
    }
    if ((Get-FileHash -LiteralPath $UvZip -Algorithm SHA256).Hash -ne $ExpectedUvSHA256) {
        throw 'uv archive SHA-256 mismatch; refusing to run unverified software.'
    }
    if (-not (Test-Path -LiteralPath $UvDir -PathType Container)) {
        New-Item -ItemType Directory -Path $UvDir | Out-Null
    }
    Expand-Archive -LiteralPath $UvZip -DestinationPath $UvDir -Force
    if (-not (Test-Path -LiteralPath $UvExe -PathType Leaf)) {
        # The official archive normally has uv.exe at root; account for a nested directory.
        $candidates = @(Get-ChildItem -LiteralPath $UvDir -Filter 'uv.exe' -File -Recurse)
        if ($candidates.Count -ne 1) { throw 'uv executable not found uniquely in checked archive.' }
        Copy-Item -LiteralPath $candidates[0].FullName -Destination $UvExe -Force
    }
}
Header 'Build tool version'
RunChecked $UvExe @('--version') 'Checking uv executable'

if (-not (Test-BuildPython -exe $VenvPython)) {
    Header 'Preparing isolated Python 3.12 (uv-managed; no system installation)'
    # uv downloads its standalone CPython into _uv_python without calling the
    # python.org installer, touching PATH, or reusing a registered Python install.
    RunChecked $UvExe @('python','install','3.12','--managed-python','--no-bin') 'Downloading managed Python'
    if (Test-Path -LiteralPath $Venv) {
        $stale = '_uv_build_env_old_' + (Get-Date -Format 'yyyyMMdd_HHmmss')
        Rename-Item -LiteralPath $Venv -NewName $stale
        Write-Host ('Previous invalid environment preserved as ' + $stale)
    }
    RunChecked $UvExe @('venv',$Venv,'--python','3.12','--managed-python') 'Creating Python virtual environment'
}
if (-not (Test-BuildPython -exe $VenvPython)) {
    throw 'Isolated Python failed to load 64-bit Python 3.12 and tkinter. No router changes.'
}
Header 'Python selected for building'
RunChecked $VenvPython @('--version') 'Checking Python runtime'

Header 'Installing application and build libraries into local environment'
RunChecked $UvExe @('pip','install','--python',$VenvPython,'--only-binary',':all:',
    '-r','requirements.txt','-r','build-requirements.txt') 'Installing build dependencies'

# Keep all tests and the bundled self-test away from the owner's real Windows profile.
function Run-Isolated([scriptblock] $Action) {
    $oldLocal = $env:LOCALAPPDATA
    $oldRoaming = $env:APPDATA
    $testProfile = Join-Path $Root ('_test_profile_' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $testProfile | Out-Null
    try {
        $env:LOCALAPPDATA = $testProfile
        $env:APPDATA = $testProfile
        & $Action
    }
    finally {
        $env:LOCALAPPDATA = $oldLocal
        $env:APPDATA = $oldRoaming
        # Never copy this isolated test profile to release output.
    }
}
Header 'Running unit tests'
Run-Isolated { RunChecked $VenvPython @('-m','unittest','discover','-s','tests','-v') 'Clean release checks' }

Header 'Creating portable Windows application'
$DistRoot = Join-Path $Root 'release'
$CleanDist = Join-Path $Root ('_clean_release_' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $CleanDist | Out-Null
$WorkDir = Join-Path $Root '_build_work'
$SpecDir = Join-Path $Root '_build_spec'
$AppName = 'BE6500_RN02_1.0.64_Manager'
RunChecked $VenvPython @('-m','PyInstaller','--noconfirm','--clean',
    '--onedir','--windowed','--contents-directory','_internal','--name',$AppName,
    '--distpath',$CleanDist,'--workpath',$WorkDir,'--specpath',$SpecDir,
    '--paths','.','run.py') 'Windows EXE packaging'

$AppFolder = Join-Path $CleanDist $AppName
$Exe = Join-Path $AppFolder ($AppName + '.exe')
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
    throw 'Portable EXE was not created.'
}

# Ship identical offline guides in the source kit and portable ZIP.
foreach ($guide in @('README_RU.txt','README_EN.txt')) {
    $source = Join-Path $Root $guide
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw ('Required user guide missing: ' + $guide)
    }
    Copy-Item -LiteralPath $source -Destination (Join-Path $AppFolder $guide) -Force
}

# RU/EN v11 is bundled inside the Python application as verified embedded data.
# The five private source archives, configs, backups and project ZIP are NEVER copied.
$ReleaseGuard = Join-Path $Root 'tools\clean_release.py'

Header 'Testing bundled EXE (no router accessed)'
Run-Isolated {
    $AppProcess = Start-Process -FilePath $Exe -ArgumentList '--self-test' -Wait -PassThru
    if ($AppProcess.ExitCode -ne 0) { throw 'Bundled EXE self-test failed. Keep build output for analysis.' }
}

$Startup = Join-Path $AppFolder 'START_BE6500.cmd'
@('@echo off','cd /d "%~dp0"','start "" "%~dp0BE6500_RN02_1.0.64_Manager.exe"') |
    Set-Content -LiteralPath $Startup -Encoding ASCII
$Notes = Join-Path $AppFolder 'READ_ME_FIRST.txt'
@(
    'BE6500 RN02 / MiWiFi 1.0.64 - clean portable release candidate 0.1.39.90 Diagnostic RC',
    '',
    'Run BE6500_RN02_1.0.64_Manager.exe or START_BE6500.cmd.',
    'Keep the entire folder including _internal.',
    'No Python installation, pip or download needed to RUN the portable app.',
    'Only intended for Xiaomi RN02 / 1.0.64. Embedded public RU/EN v11; no private ZIP bundled.',
    'NAND inspection reads only sysfs counters and does not certify flash integrity.',
    'RELEASE CANDIDATE: test on your own RN02 before wider distribution.'
) | Set-Content -LiteralPath $Notes -Encoding ASCII

# No Compress-Archive over an existing working directory. The Python guard checks
# exact root entries, the approved candidate hashes, and every ZIP member digest.
$StagedZip = Join-Path $CleanDist ($AppName + '_FULL_PORTABLE_WIN64.zip')
RunChecked $VenvPython @($ReleaseGuard,'package',$AppFolder,$StagedZip) 'Clean portable archive privacy gate'
if (-not (Test-Path -LiteralPath $DistRoot)) { New-Item -ItemType Directory -Path $DistRoot | Out-Null }
$FinalApp = Join-Path $DistRoot $AppName
$Zip = Join-Path $DistRoot ($AppName + '_FULL_PORTABLE_WIN64.zip')
$LegacyZip = Join-Path $DistRoot ($AppName + '_PREVIOUS_WIN64.zip')
# Preserve prior outputs rather than mixing them with new files.
$Previous = Join-Path $Root ('_previous_release_' + [Guid]::NewGuid().ToString('N'))
if ((Test-Path -LiteralPath $FinalApp) -or (Test-Path -LiteralPath $Zip) -or (Test-Path -LiteralPath $LegacyZip)) {
    New-Item -ItemType Directory -Path $Previous | Out-Null
    if (Test-Path -LiteralPath $FinalApp) { Move-Item -LiteralPath $FinalApp -Destination $Previous }
    if (Test-Path -LiteralPath $Zip) { Move-Item -LiteralPath $Zip -Destination $Previous }
    if (Test-Path -LiteralPath $LegacyZip) { Move-Item -LiteralPath $LegacyZip -Destination $Previous }
}
Move-Item -LiteralPath $AppFolder -Destination $FinalApp
Move-Item -LiteralPath $StagedZip -Destination $Zip
$Exe = Join-Path $FinalApp ($AppName + '.exe')
$Sha = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash
$Checksum = Join-Path $DistRoot 'SHA256SUMS.txt'
"$Sha  ${AppName}_FULL_PORTABLE_WIN64.zip" | Set-Content -LiteralPath $Checksum -Encoding ASCII
Header 'BUILD COMPLETE'
Write-Host ('Portable EXE: ' + $Exe) -ForegroundColor Green
Write-Host ('Clean portable ZIP: ' + $Zip) -ForegroundColor Green
Write-Host ('SHA256 ZIP: ' + $Sha)
Write-Host 'FULL UI EMBEDDED V11 RC - first verify on your own device.' -ForegroundColor Yellow
