# SPDX-License-Identifier: Apache-2.0
# Builds one set of the MSVC acceptance programs (docs/plans/2026-12-06-windows-corpus.md: set B in slice 4, set C
# in slice 6) with Microsoft's cl.exe and link.exe, for one architecture: every program of the set at /MT and /MD,
# /O2 and /O1, each with its PDB beside it.
#
# usage (in a Developer environment for ARCH, as ilammy/msvc-dev-cmd sets up):
#   pwsh tools/flywheel/msvc-acceptance-build.ps1 -Arch x64 -Set C -Out out
#
# The set's sources are downloaded from the URLs pinned in msvc-acceptance.json and checked against their SHA-256
# before anything is unpacked. A program source written `repo:PATH` is an owned driver in this repository. Output: OUT/<arch>-<runtime>-<opt>/<program>.exe and .pdb, and OUT/meta-<arch>.jsonl with
# one line per binary for tools/flywheel/msvc_acceptance.py --meta. The binaries link Microsoft's runtime and must
# not be published (see .github/workflows/msvc-acceptance.yml).

param(
    [Parameter(Mandatory = $true)][ValidateSet("x86", "x64")][string]$Arch,
    [Parameter(Mandatory = $true)][ValidateSet("B", "C")][string]$Set,
    [Parameter(Mandatory = $true)][string]$Out
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true

$recipe = Get-Content -Raw (Join-Path $PSScriptRoot "msvc-acceptance.json") | ConvertFrom-Json
$repo = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$sourcesOfSet = @($recipe.sources | Where-Object { $_.set -eq $Set })
$programsOfSet = @($recipe.programs | Where-Object { $_.set -eq $Set })
if ($programsOfSet.Count -eq 0) { throw "msvc-acceptance.json has no programs in set $Set" }
$work = Join-Path ([System.IO.Path]::GetTempPath()) "msvc-acceptance-$Arch"
New-Item -ItemType Directory -Force -Path $work, $Out | Out-Null
$Out = (Resolve-Path $Out).Path

foreach ($source in $sourcesOfSet) {
    $archive = Join-Path $work $source.file
    Invoke-WebRequest -Uri $source.url -OutFile $archive -UseBasicParsing
    $digest = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
    if ($digest -ne $source.sha256) {
        throw "$($source.url): SHA-256 $digest, expected $($source.sha256)"
    }
    if ($source.file.EndsWith(".zip")) {
        $into = if ($source.into) { Join-Path $work $source.into } else { $work }
        Expand-Archive -Path $archive -DestinationPath $into -Force
    } else {
        # Windows' own bsdtar: Git's GNU tar, often first on PATH, reads `C:` as a remote host.
        & "$env:SystemRoot\System32\tar.exe" -xzf $archive -C $work
    }
}

$toolset = $env:VCToolsVersion
if (-not $toolset) { throw "VCToolsVersion is not set: run in a Visual Studio developer environment" }
Write-Host "MSVC tools $toolset ($Arch), UCRT $env:UCRTVersion, set $Set, cl.exe at $((Get-Command cl.exe).Source)"
$meta = Join-Path $Out "meta-$Arch.jsonl"
Remove-Item -ErrorAction Ignore $meta

foreach ($runtime in @("MT", "MD")) {
    foreach ($opt in @("O2", "O1")) {
        $configuration = "$Arch-$runtime-$opt"
        $bin = Join-Path $Out $configuration
        New-Item -ItemType Directory -Force -Path $bin | Out-Null
        foreach ($program in $programsOfSet) {
            $objects = Join-Path $work "obj-$configuration-$($program.name)"
            New-Item -ItemType Directory -Force -Path $objects | Out-Null
            $sources = $program.sources | ForEach-Object {
                if ($_.StartsWith("repo:")) { Join-Path $repo $_.Substring(5) } else { Join-Path $work $_ }
            }
            $includes = @($program.includes | Where-Object { $_ } | ForEach-Object { "/I$(Join-Path $work $_)" })
            $compile = @("/nologo", "/c", "/$runtime", "/$opt", "/Zi", "/GS", "/W0", "/DNDEBUG",
                "/Fd:$(Join-Path $objects "compile.pdb")",
                # /Fo names a directory for several sources, which only its trailing backslash says.
                "/Fo:$objects\") + $includes + $program.cflags + $sources
            & cl.exe @compile
            $objs = Get-ChildItem -Path $objects -Filter *.obj | ForEach-Object { $_.FullName }
            $image = Join-Path $bin "$($program.name).exe"
            $link = @("/nologo", "/DEBUG:FULL", "/OPT:REF", "/OPT:ICF", "/INCREMENTAL:NO",
                "/OUT:$image", "/PDB:$(Join-Path $bin "$($program.name).pdb")") + $objs
            & link.exe @link
            $record = [ordered]@{
                pe = "$configuration/$($program.name).exe"; program = $program.name; toolset = $toolset
                opt = $opt; mode = "Release"; flag = "/$runtime"; set = $Set; ucrt = $env:UCRTVersion
            }
            Add-Content -Path $meta -Value ($record | ConvertTo-Json -Compress)
        }
    }
}
Get-ChildItem -Recurse $Out | Select-Object FullName, Length | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
