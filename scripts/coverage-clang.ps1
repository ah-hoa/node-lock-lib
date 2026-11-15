# NodeLock - Clang source-based MC/DC coverage on Windows.
#
# Configures a dedicated build directory with the GNU-style clang driver,
# builds with Ninja, runs the test suite with LLVM profile output, merges the
# profiles, and prints the MC/DC summary for src/.
#
# MSVC's link.exe emits profraw files with an empty symbol-name section, so
# this script links with lld (-fuse-ld=lld).  Use clang.exe, not clang-cl;
# CMake rejects clang-cl when NODELOCK_COVERAGE is enabled on Windows.
#
# SPDX-License-Identifier: MIT
[CmdletBinding()]
param(
    [string]$BuildDir = "build-win-cov",
    [string]$MinMcdc = "",
    [string]$Ignore = '(^|[\\/])(tests|third_party)[\\/]',
    [int]$Jobs = 0
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if ($Jobs -le 0) {
        $Jobs = [Environment]::ProcessorCount
    }

    # --- Locate Visual Studio and import the MSVC environment. -------------
    $vswhere = Join-Path ${env:ProgramFiles(x86)} `
        "Microsoft Visual Studio\Installer\vswhere.exe"
    $vsPath = $null
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath
    }
    if (-not $vsPath) {
        $candidates = @(
            "$env:ProgramFiles\Microsoft Visual Studio\2022\*\Common7\Tools\VsDevCmd.bat",
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\*\Common7\Tools\VsDevCmd.bat"
        )
        $devCmdCandidate = Get-ChildItem -Path $candidates -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($devCmdCandidate) {
            $vsPath = Split-Path -Parent (Split-Path -Parent `
                (Split-Path -Parent $devCmdCandidate.FullName))
        }
    }
    if (-not $vsPath) {
        throw "Visual Studio with the C++ toolchain was not found."
    }
    $devCmd = Join-Path $vsPath "Common7\Tools\VsDevCmd.bat"
    if (-not (Test-Path $devCmd)) {
        throw "VsDevCmd.bat not found under $vsPath."
    }
    $envLines = & cmd.exe /c "`"$devCmd`" -arch=x64 -no_logo >nul && set"
    foreach ($line in $envLines) {
        if ($line -match '^([^=]+)=(.*)$') {
            Set-Item -Path "env:$($matches[1])" -Value $matches[2]
        }
    }

    # --- Locate LLVM (clang, llvm-profdata, llvm-cov). ---------------------
    $llvmCandidates = @()
    if ($env:LLVM_ROOT) {
        $llvmCandidates += (Join-Path $env:LLVM_ROOT "bin")
    }
    if ($env:VCINSTALLDIR) {
        $llvmCandidates += (Join-Path $env:VCINSTALLDIR "Tools\Llvm\x64\bin")
        $llvmCandidates += (Join-Path $env:VCINSTALLDIR "Tools\Llvm\bin")
    }
    $llvmCandidates += "C:\Program Files\LLVM\bin"
    $clangOnPath = Get-Command clang.exe -ErrorAction SilentlyContinue
    if ($clangOnPath) {
        $llvmCandidates += (Split-Path -Parent $clangOnPath.Source)
    }
    $llvmBin = $llvmCandidates |
        Where-Object { Test-Path (Join-Path $_ "clang.exe") } |
        Select-Object -First 1
    if (-not $llvmBin) {
        throw "Clang was not found. Install the LLVM tools or set LLVM_ROOT."
    }
    $clang = Join-Path $llvmBin "clang.exe"
    $clangxx = Join-Path $llvmBin "clang++.exe"
    if (-not (Test-Path $clangxx)) {
        $clangxx = $clang
    }
    $llvmProfdata = Join-Path $llvmBin "llvm-profdata.exe"
    if (-not (Test-Path $llvmProfdata)) {
        $onPath = Get-Command llvm-profdata.exe -ErrorAction SilentlyContinue
        if ($onPath) {
            $llvmProfdata = $onPath.Source
        }
    }
    $llvmCov = Join-Path $llvmBin "llvm-cov.exe"
    if (-not (Test-Path $llvmCov)) {
        $onPath = Get-Command llvm-cov.exe -ErrorAction SilentlyContinue
        if ($onPath) {
            $llvmCov = $onPath.Source
        }
    }
    foreach ($tool in @($clang, $clangxx, $llvmProfdata, $llvmCov)) {
        if (-not (Test-Path $tool)) {
            throw "Required tool not found: $tool"
        }
    }

    $ninja = Get-Command ninja.exe -ErrorAction SilentlyContinue
    if (-not $ninja) {
        throw "Ninja was not found on PATH."
    }
    $cmake = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if (-not $cmake) {
        throw "CMake was not found on PATH."
    }
    $ctest = Get-Command ctest.exe -ErrorAction SilentlyContinue
    if (-not $ctest) {
        throw "CTest was not found on PATH."
    }

    Write-Host "Using clang: $clang"
    & $clang --version | Select-Object -First 1

    $buildPath = Join-Path $root $BuildDir
    $profDir = Join-Path $buildPath "profdata"
    if (Test-Path $profDir) {
        Remove-Item -Recurse -Force $profDir
    }
    New-Item -ItemType Directory -Path $profDir -Force | Out-Null

    # --- Configure and build. ----------------------------------------------
    & $cmake -S $root -B $buildPath -G Ninja `
        -DCMAKE_BUILD_TYPE=Debug `
        "-DCMAKE_C_COMPILER=$clang" `
        "-DCMAKE_CXX_COMPILER=$clangxx" `
        -DNODELOCK_CRYPTO=monocypher `
        -DNODELOCK_COVERAGE=ON `
        -DNODELOCK_FAULT_INJECTION=ON `
        -DNODELOCK_TPM=ON
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed."
    }

    & $cmake --build $buildPath -j $Jobs
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed."
    }

    # --- Run the suite and merge profiles. ---------------------------------
    $env:LLVM_PROFILE_FILE = Join-Path $profDir "%p.profraw"
    & $ctest --test-dir $buildPath --output-on-failure
    if ($LASTEXITCODE -ne 0) {
        throw "Tests failed."
    }

    $profiles = @(Get-ChildItem -Path $profDir -Filter "*.profraw" |
        ForEach-Object { $_.FullName })
    if ($profiles.Count -eq 0) {
        throw "No profraw files were produced."
    }
    $merged = Join-Path $profDir "merged.profdata"
    & $llvmProfdata merge -sparse @profiles -o $merged
    if ($LASTEXITCODE -ne 0) {
        throw "llvm-profdata merge failed."
    }

    # --- Report. -----------------------------------------------------------
    $exe = Join-Path $buildPath "nodelock-tests.exe"
    if (-not (Test-Path $exe)) {
        throw "Test executable not found: $exe"
    }
    $summary = Join-Path $profDir "mcdc-summary.txt"
    Write-Host ""
    Write-Host "== MC/DC summary (src/ only) =="
    & $llvmCov report $exe "--instr-profile=$merged" -show-mcdc-summary `
        "--ignore-filename-regex=$Ignore" | Tee-Object -FilePath $summary
    if ($LASTEXITCODE -ne 0) {
        throw "llvm-cov report failed."
    }

    $detail = Join-Path $profDir "mcdc.txt"
    & $llvmCov show $exe "--instr-profile=$merged" -show-mcdc `
        "--ignore-filename-regex=$Ignore" | Set-Content -Path $detail
    if ($LASTEXITCODE -ne 0) {
        throw "llvm-cov show failed."
    }

    if ($MinMcdc -ne "") {
        $totalLine = Get-Content $summary |
            Where-Object { $_ -match '^TOTAL' } |
            Select-Object -Last 1
        if (-not $totalLine) {
            throw "Could not find the TOTAL line in $summary."
        }
        $percentages = [regex]::Matches($totalLine, '([0-9]+\.[0-9]+)%')
        if ($percentages.Count -eq 0) {
            throw "Could not parse the MC/DC total from: $totalLine"
        }
        $measured = [double]$percentages[$percentages.Count - 1].Groups[1].Value
        $minimum = [double]$MinMcdc
        Write-Host ("MC/DC total: {0:F2}% (minimum {1:F2}%)" -f $measured, $minimum)
        if ($measured -lt $minimum) {
            throw ("MC/DC total {0:F2}% is below the {1:F2}% minimum." -f `
                $measured, $minimum)
        }
    }

    Write-Host ""
    Write-Host "Summary: $summary"
    Write-Host "Per-decision detail: $detail"
} finally {
    Pop-Location
}
