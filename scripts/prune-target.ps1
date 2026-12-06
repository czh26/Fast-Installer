<#
.SYNOPSIS
    Fast-Uninstaller 智能编译产物清理脚本（适配 Cargo 1.100+ 新版 build-dir 布局）。

.DESCRIPTION
    在不降低 Cargo.toml 中 debug = 2 调试能力、且不误删热依赖缓存的前提下：
    1. Phase A（build/）：解析 target/<profile>/build/<pkg>/<hash>/fingerprint/*.json 的真实
       依赖指纹有向图，执行 Mark-and-Sweep 标记清除，精准回收不可达的历史旧哈希与测试残留。
    2. Phase B（incremental/）：每个工作区生产 crate 仅保留最新 1 份热增量（codegen），
       回收历史重复增量目录、测试增量目录与可选的 check/clippy 增量目录。
    3. Phase C（可选）：-DropReleaseIntermediate 清理 release/release-shell 中间 build/，
       仅保留顶层最终产物（uninstaller.exe / uninstaller_shell.dll）。

.EXAMPLE
    .\scripts\prune-target.ps1 -DryRun
    .\scripts\prune-target.ps1
    .\scripts\prune-target.ps1 -Profiles debug -KeepTests
    .\scripts\prune-target.ps1 -Profiles release,release-shell -DropReleaseIntermediate
#>
[CmdletBinding()]
param(
    [string]$TargetDir = '',
    [string[]]$Profiles = @(),
    [switch]$KeepTests,
    [switch]$KeepCheckIncremental,
    [switch]$DropIncremental,
    [switch]$DropReleaseIntermediate,
    [string[]]$PreferIncrementalDirs = @(),
    [switch]$DryRun,
    [switch]$Force,
    [switch]$Quiet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Format-ByteSize {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) {
        return ('{0:N2} GB' -f ($Bytes / 1GB))
    }
    if ($Bytes -ge 1MB) {
        return ('{0:N2} MB' -f ($Bytes / 1MB))
    }
    if ($Bytes -ge 1KB) {
        return ('{0:N1} KB' -f ($Bytes / 1KB))
    }
    return ('{0} B' -f $Bytes)
}

function Convert-UInt64ToLeHex {
    param([uint64]$Value)
    $bytes = [System.BitConverter]::GetBytes($Value)
    $sb = New-Object System.Text.StringBuilder 16
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        [void]$sb.Append($bytes[$i].ToString('x2'))
    }
    return $sb.ToString()
}

function Get-DirectorySizeBytes {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [long]0
    }
    $sum = [long]0
    $stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
    $stack.Push((New-Object System.IO.DirectoryInfo $Path))
    while ($stack.Count -gt 0) {
        $dirInfo = $stack.Pop()
        try {
            foreach ($fi in $dirInfo.EnumerateFiles()) {
                $sum += $fi.Length
            }
            foreach ($sub in $dirInfo.EnumerateDirectories()) {
                $stack.Push($sub)
            }
        } catch {
            # 忽略权限或并发锁定的子目录
        }
    }
    return $sum
}

function Remove-DirectorySafe {
    param(
        [string]$Path,
        [switch]$Simulate,
        [ref]$LockedList
    )
    $bytes = Get-DirectorySizeBytes -Path $Path
    if ($Simulate) {
        return $bytes
    }
    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        return $bytes
    } catch {
        $LockedList.Value.Add($Path) | Out-Null
        return [long]0
    }
}

function Extract-DepsFingerprints {
    <#
    .SYNOPSIS
        从 Cargo fingerprint JSON 原文中提取 deps[*][1]（依赖名）与 deps[*][3]（64 位无符号指纹小端十六进制）。
        使用精确字符扫描 + [uint64]::Parse，规避 Windows PowerShell 5.1 ConvertFrom-Json
        对大于 Int64.MaxValue 整数转 Double 造成的精度丢失，且比完整 JSON 解析快一个数量级。
    #>
    param([string]$JsonText)

    $result = New-Object 'System.Collections.Generic.List[hashtable]'
    $keyIdx = $JsonText.IndexOf('"deps":', [System.StringComparison]::Ordinal)
    if ($keyIdx -lt 0) {
        return ,$result
    }
    $arrStart = $JsonText.IndexOf('[', $keyIdx + 7)
    if ($arrStart -lt 0) {
        return ,$result
    }

    # 查找与 deps 数组开括号配对的闭括号（正确跳过字符串字面量与转义字符）
    $depth = 0
    $inStr = $false
    $escaped = $false
    $arrEnd = -1
    $len = $JsonText.Length
    for ($i = $arrStart; $i -lt $len; $i++) {
        $ch = $JsonText[$i]
        if ($inStr) {
            if ($escaped) {
                $escaped = $false
            } elseif ($ch -eq '\') {
                $escaped = $true
            } elseif ($ch -eq '"') {
                $inStr = $false
            }
        } else {
            if ($ch -eq '"') {
                $inStr = $true
            } elseif ($ch -eq '[') {
                $depth++
            } elseif ($ch -eq ']') {
                $depth--
                if ($depth -eq 0) {
                    $arrEnd = $i
                    break
                }
            }
        }
    }
    if ($arrEnd -le $arrStart + 1) {
        return ,$result
    }

    $depsSlice = $JsonText.Substring($arrStart + 1, $arrEnd - $arrStart - 1)
    $regexMatches = [regex]::Matches($depsSlice, '\[\s*\d+\s*,\s*"((?:\\.|[^"\\])*)"\s*,\s*(?:true|false)\s*,\s*(\d+)\s*\]')
    foreach ($m in $regexMatches) {
        $depName = $m.Groups[1].Value
        $val = [uint64]::Parse($m.Groups[2].Value, [System.Globalization.CultureInfo]::InvariantCulture)
        $result.Add(@{
            Name  = $depName
            FpHex = (Convert-UInt64ToLeHex -Value $val)
        }) | Out-Null
    }
    return ,$result
}

function Resolve-WorkspaceInfo {
    param([string]$RootDir)

    $pkgNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $prodCrateNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$prodCrateNames.Add('build_script_build')

    $manifestPath = Join-Path $RootDir 'Cargo.toml'
    $metadataOk = $false

    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $metaRaw = & cargo metadata --no-deps --format-version 1 --manifest-path $manifestPath 2>$null
            if ($LASTEXITCODE -eq 0 -and $metaRaw) {
                $metaJson = ($metaRaw -join "`n") | ConvertFrom-Json
                foreach ($pkg in @($metaJson.packages)) {
                    if ($pkg.name) {
                        [void]$pkgNames.Add([string]$pkg.name)
                        [void]$prodCrateNames.Add(([string]$pkg.name).Replace('-', '_'))
                    }
                    foreach ($t in @($pkg.targets)) {
                        $kinds = @($t.kind)
                        $isProdTarget = $false
                        foreach ($k in $kinds) {
                            if ($k -in @('bin', 'lib', 'rlib', 'dylib', 'cdylib', 'staticlib', 'proc-macro', 'custom-build')) {
                                $isProdTarget = $true
                                break
                            }
                        }
                        if ($isProdTarget -and $t.name) {
                            [void]$prodCrateNames.Add(([string]$t.name).Replace('-', '_'))
                        }
                    }
                }
                if ($pkgNames.Count -gt 0) {
                    $metadataOk = $true
                }
            }
        } catch {
            $metadataOk = $false
        }
    }

    if (-not $metadataOk) {
        # 兜底解析 crates/*/Cargo.toml
        $cratesDir = Join-Path $RootDir 'crates'
        if (Test-Path -LiteralPath $cratesDir) {
            foreach ($toml in @(Get-ChildItem -LiteralPath $cratesDir -Recurse -Depth 2 -Filter 'Cargo.toml' -File -ErrorAction SilentlyContinue)) {
                $content = Get-Content -LiteralPath $toml.FullName -Raw -ErrorAction SilentlyContinue
                if ($content -match '(?ms)\[package\].*?^\s*name\s*=\s*"([^"]+)"') {
                    $n = $Matches[1]
                    [void]$pkgNames.Add($n)
                    [void]$prodCrateNames.Add($n.Replace('-', '_'))
                }
            }
        }
    }

    return @{
        Packages       = $pkgNames
        ProdCrateNames = $prodCrateNames
    }
}

function Test-ProfileBuildLocked {
    param([string]$ProfileDirPath)
    foreach ($lockName in @('.cargo-build-lock', '.cargo-lock', '.cargo-artifact-lock')) {
        $lockPath = Join-Path $ProfileDirPath $lockName
        if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
            continue
        }
        $fs = $null
        try {
            $fs = [System.IO.File]::Open(
                $lockPath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
        } catch {
            return $true
        } finally {
            if ($null -ne $fs) {
                $fs.Dispose()
            }
        }
    }
    return $false
}

function Test-HasObjectFile {
    param([string]$DirPath)
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($DirPath)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        try {
            foreach ($f in [System.IO.Directory]::EnumerateFiles($cur, '*.o')) {
                return $true
            }
            foreach ($sub in [System.IO.Directory]::EnumerateDirectories($cur)) {
                $stack.Push($sub)
            }
        } catch {
            # 忽略访问异常
        }
    }
    return $false
}

function Get-IncrementalSessionTimeUtc {
    param([string]$IncDirPath)
    $latest = [datetime]::MinValue
    try {
        foreach ($sub in [System.IO.Directory]::EnumerateDirectories($IncDirPath, 's-*')) {
            $t = [System.IO.Directory]::GetLastWriteTimeUtc($sub)
            if ($t -gt $latest) {
                $latest = $t
            }
        }
    } catch {
        # 回退到目录时间
    }
    if ($latest -eq [datetime]::MinValue) {
        try {
            $latest = [System.IO.Directory]::GetLastWriteTimeUtc($IncDirPath)
        } catch {
            $latest = [datetime]::MinValue
        }
    }
    return $latest
}

# 1. 解析并校验 TargetDir
if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        $TargetDir = $env:CARGO_TARGET_DIR
    } else {
        $TargetDir = Join-Path $repoRoot 'target'
    }
}
$TargetDir = [System.IO.Path]::GetFullPath($TargetDir)

if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
    if (-not $Quiet) {
        Write-Host "[prune] target 目录不存在，无需清理：$TargetDir" -ForegroundColor Yellow
    }
    exit 0
}

$hasCacheTag = Test-Path -LiteralPath (Join-Path $TargetDir 'CACHEDIR.TAG')
$hasRustcInfo = Test-Path -LiteralPath (Join-Path $TargetDir '.rustc_info.json')
if (-not ($hasCacheTag -or $hasRustcInfo)) {
    Write-Error "[prune] 安全拦截：$TargetDir 缺少 CACHEDIR.TAG 与 .rustc_info.json，不是有效的 Cargo target 目录。"
    exit 1
}

# 2. 解析工作区成员与目标 profile
$wsInfo = Resolve-WorkspaceInfo -RootDir $repoRoot
if ($wsInfo.Packages.Count -eq 0) {
    Write-Error "[prune] 无法识别工作区包名，已中止清理以防误删。"
    exit 1
}

$targetProfiles = New-Object 'System.Collections.Generic.List[string]'
if ($Profiles.Count -gt 0) {
    foreach ($p in $Profiles) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $pDir = Join-Path $TargetDir $p
            if (Test-Path -LiteralPath $pDir -PathType Container) {
                if (-not $targetProfiles.Contains($p)) {
                    $targetProfiles.Add($p) | Out-Null
                }
            }
        }
    }
} else {
    foreach ($sub in @(Get-ChildItem -LiteralPath $TargetDir -Directory -ErrorAction SilentlyContinue)) {
        if ($sub.Name -in @('tmp', 'doc', 'package')) {
            continue
        }
        $hasBuild = Test-Path -LiteralPath (Join-Path $sub.FullName 'build') -PathType Container
        $hasInc = Test-Path -LiteralPath (Join-Path $sub.FullName 'incremental') -PathType Container
        if ($hasBuild -or $hasInc) {
            $targetProfiles.Add($sub.Name) | Out-Null
        }
    }
}

if ($targetProfiles.Count -eq 0) {
    if (-not $Quiet) {
        Write-Host "[prune] 未发现可清理的 profile 目录。" -ForegroundColor Yellow
    }
    exit 0
}

$preferIncSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($name in $PreferIncrementalDirs) {
    if (-not [string]::IsNullOrWhiteSpace($name)) {
        [void]$preferIncSet.Add($name)
    }
}

$totalBeforeBytes = [long]0
$totalReclaimedBytes = [long]0
$totalDeletedDirs = 0
$lockedPaths = New-Object 'System.Collections.Generic.List[string]'
$nowUtc = [datetime]::UtcNow

foreach ($profile in $targetProfiles) {
    $profileDir = Join-Path $TargetDir $profile
    if (Test-ProfileBuildLocked -ProfileDirPath $profileDir) {
        if (-not $Quiet) {
            Write-Host ("[跳过] [{0}] 检测到活跃的 Cargo 编译锁，为避免并发冲突已跳过该 profile。" -f $profile) -ForegroundColor Yellow
        }
        continue
    }

    $profileBefore = Get-DirectorySizeBytes -Path $profileDir
    $totalBeforeBytes += $profileBefore

    $profileReclaimed = [long]0
    $profileDeletedDirs = 0

    $buildRoot = Join-Path $profileDir 'build'
    $incRoot = Join-Path $profileDir 'incremental'
    $isReleaseProfile = ($profile -eq 'release') -or ($profile -like 'release-*')

    # --- Phase C 优先短路：若显式要求释放 release 中间 build/，直接清理 ---
    if ($DropReleaseIntermediate -and $isReleaseProfile -and (Test-Path -LiteralPath $buildRoot -PathType Container)) {
        $freed = Remove-DirectorySafe -Path $buildRoot -Simulate:$DryRun -LockedList ([ref]$lockedPaths)
        $profileReclaimed += $freed
        if ($freed -gt 0 -or $DryRun) {
            $profileDeletedDirs++
        }
    } elseif (Test-Path -LiteralPath $buildRoot -PathType Container) {
        # --- Phase A：Cargo 1.100 build/ 指纹依赖图 Mark-and-Sweep GC ---
        $hasLegacyDeps = Test-Path -LiteralPath (Join-Path $profileDir 'deps') -PathType Container
        $hasLegacyFp = Test-Path -LiteralPath (Join-Path $profileDir '.fingerprint') -PathType Container

        $fpIndex = @{}
        $unitMeta = @{}
        $allHashDirs = New-Object 'System.Collections.Generic.List[string]'
        $unindexedDirs = New-Object 'System.Collections.Generic.List[string]'

        foreach ($pkgDir in @(Get-ChildItem -LiteralPath $buildRoot -Directory -ErrorAction SilentlyContinue)) {
            foreach ($hashDir in @(Get-ChildItem -LiteralPath $pkgDir.FullName -Directory -ErrorAction SilentlyContinue)) {
                $hashPath = $hashDir.FullName
                $allHashDirs.Add($hashPath) | Out-Null

                $fpDir = Join-Path $hashPath 'fingerprint'
                if (-not (Test-Path -LiteralPath $fpDir -PathType Container)) {
                    $unindexedDirs.Add($hashPath) | Out-Null
                    continue
                }

                $jsonFile = Get-ChildItem -LiteralPath $fpDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($null -eq $jsonFile) {
                    $unindexedDirs.Add($hashPath) | Out-Null
                    continue
                }

                $unitName = [System.IO.Path]::GetFileNameWithoutExtension($jsonFile.Name)
                $hashFile = Join-Path $fpDir $unitName
                $fpHex = ''
                if (Test-Path -LiteralPath $hashFile -PathType Leaf) {
                    $fpHex = ([System.IO.File]::ReadAllText($hashFile)).Trim()
                }

                $jsonText = [System.IO.File]::ReadAllText($jsonFile.FullName)
                $depFps = Extract-DepsFingerprints -JsonText $jsonText

                $outDir = Join-Path $hashPath 'out'
                $hasCodegenOut = $false
                $hasRmetaOut = $false
                if (Test-Path -LiteralPath $outDir -PathType Container) {
                    foreach ($outFile in [System.IO.Directory]::EnumerateFiles($outDir)) {
                        $ext = [System.IO.Path]::GetExtension($outFile)
                        if ($ext -eq '.rmeta') {
                            $hasRmetaOut = $true
                        } elseif ($ext -in @('.exe', '.dll', '.rlib', '.lib', '.o', '.obj', '.pyd', '.so', '.dylib')) {
                            $hasCodegenOut = $true
                            break
                        }
                    }
                }
                $isCheck = $hasRmetaOut -and (-not $hasCodegenOut) -and ($unitName -notlike 'run-build-script*')

                $modUtc = $hashDir.LastWriteTimeUtc
                $invokedTs = Join-Path $fpDir 'invoked.timestamp'
                if (Test-Path -LiteralPath $invokedTs -PathType Leaf) {
                    $tsUtc = [System.IO.File]::GetLastWriteTimeUtc($invokedTs)
                    if ($tsUtc -gt $modUtc) {
                        $modUtc = $tsUtc
                    }
                }

                if (-not [string]::IsNullOrEmpty($fpHex)) {
                    if (-not $fpIndex.ContainsKey($fpHex)) {
                        $fpIndex[$fpHex] = New-Object 'System.Collections.Generic.List[string]'
                    }
                    $fpIndex[$fpHex].Add($hashPath) | Out-Null
                }

                $unitMeta[$hashPath] = @{
                    Pkg      = $pkgDir.Name
                    UnitName = $unitName
                    FpHex    = $fpHex
                    DepFps   = $depFps
                    ModUtc   = $modUtc
                    IsCheck  = $isCheck
                    OutDir   = $outDir
                }
            }
        }

        if ($unitMeta.Count -eq 0 -and ($hasLegacyDeps -or $hasLegacyFp)) {
            Write-Warning "[prune] [$profile] 检测到旧版 Cargo target 布局（deps/.fingerprint），已跳过 build/ 清理。"
        } elseif ($unitMeta.Count -gt 0) {
            # 1) 顶层产物锚点（对抗 git checkout 回退命中旧时间戳缓存）
            $topArtifacts = @{}
            foreach ($topFile in @(Get-ChildItem -LiteralPath $profileDir -File -ErrorAction SilentlyContinue)) {
                if ($topFile.Extension -in @('.exe', '.dll', '.rlib', '.lib')) {
                    $topArtifacts[$topFile.Name.ToLowerInvariant()] = @{
                        Length = $topFile.Length
                        Mtime  = $topFile.LastWriteTimeUtc
                    }
                }
            }

            $liveSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $bfsQueue = New-Object 'System.Collections.Generic.Queue[string]'
            $seedDepsOnly = New-Object 'System.Collections.Generic.List[string]'

            # 按工作区包收集非测试与测试单元
            $wsProdGroups = @{}
            $wsTestGroups = @{}
            $wsPkgNewestProdMod = @{}

            foreach ($kv in $unitMeta.GetEnumerator()) {
                $path = $kv.Key
                $meta = $kv.Value
                if (-not $wsInfo.Packages.Contains($meta.Pkg)) {
                    continue
                }

                # 检查是否与顶层可执行文件/DLL 精确匹配
                if ($topArtifacts.Count -gt 0 -and (Test-Path -LiteralPath $meta.OutDir -PathType Container)) {
                    foreach ($f in @(Get-ChildItem -LiteralPath $meta.OutDir -File -ErrorAction SilentlyContinue)) {
                        $keyName = $f.Name.ToLowerInvariant()
                        if ($topArtifacts.ContainsKey($keyName)) {
                            $topInfo = $topArtifacts[$keyName]
                            $deltaSec = [math]::Abs(($f.LastWriteTimeUtc - $topInfo.Mtime).TotalSeconds)
                            if ($f.Length -eq $topInfo.Length -and $deltaSec -le 2.0) {
                                if ($liveSet.Add($path)) {
                                    $bfsQueue.Enqueue($path)
                                }
                            }
                        }
                    }
                }

                $groupKey = '{0}|{1}|{2}' -f $meta.Pkg, $meta.UnitName, $meta.IsCheck
                if ($meta.UnitName -like 'test-*') {
                    if (-not $wsTestGroups.ContainsKey($groupKey)) {
                        $wsTestGroups[$groupKey] = New-Object 'System.Collections.Generic.List[string]'
                    }
                    $wsTestGroups[$groupKey].Add($path) | Out-Null
                } else {
                    if (-not $wsProdGroups.ContainsKey($groupKey)) {
                        $wsProdGroups[$groupKey] = New-Object 'System.Collections.Generic.List[string]'
                    }
                    $wsProdGroups[$groupKey].Add($path) | Out-Null

                    if (($meta.UnitName -notlike 'build-script-*') -and ($meta.UnitName -notlike 'run-build-script-*')) {
                        if ((-not $wsPkgNewestProdMod.ContainsKey($meta.Pkg)) -or ($meta.ModUtc -gt $wsPkgNewestProdMod[$meta.Pkg])) {
                            $wsPkgNewestProdMod[$meta.Pkg] = $meta.ModUtc
                        }
                    }
                }
            }

            # 2) 工作区生产单元每组保留最新 1 份作为 Root
            foreach ($g in $wsProdGroups.Values) {
                $latestPath = $g | Sort-Object { $unitMeta[$_].ModUtc } -Descending | Select-Object -First 1
                if ($latestPath -and $liveSet.Add($latestPath)) {
                    $bfsQueue.Enqueue($latestPath)
                }
            }

            # 3) 测试单元策略：
            #    -KeepTests：保留每组最新 1 份测试单元及其全部依赖
            #    默认：不保留测试 .exe/.pdb 本体；仅当该包在当前 profile 尚无生产单元时，
            #          保护其第三方依赖不被误删
            foreach ($g in $wsTestGroups.Values) {
                $latestTestPath = $g | Sort-Object { $unitMeta[$_].ModUtc } -Descending | Select-Object -First 1
                if (-not $latestTestPath) {
                    continue
                }
                if ($KeepTests) {
                    if ($liveSet.Add($latestTestPath)) {
                        $bfsQueue.Enqueue($latestTestPath)
                    }
                } else {
                    $tm = $unitMeta[$latestTestPath]
                    $hasProd = $wsPkgNewestProdMod.ContainsKey($tm.Pkg)
                    if (-not $hasProd) {
                        $seedDepsOnly.Add($latestTestPath) | Out-Null
                    }
                }
            }

            # 4) BFS 标记全部可达依赖
            $unresolvedEdges = 0
            foreach ($testPath in $seedDepsOnly) {
                $testMeta = $unitMeta[$testPath]
                foreach ($dep in $testMeta.DepFps) {
                    if ($fpIndex.ContainsKey($dep.FpHex)) {
                        foreach ($depDir in $fpIndex[$dep.FpHex]) {
                            if ($liveSet.Add($depDir)) {
                                $bfsQueue.Enqueue($depDir)
                            }
                        }
                    } elseif (-not ($wsInfo.ProdCrateNames.Contains($dep.Name))) {
                        $unresolvedEdges++
                    }
                }
            }

            while ($bfsQueue.Count -gt 0) {
                $cur = $bfsQueue.Dequeue()
                $cm = $unitMeta[$cur]
                if ($null -eq $cm) {
                    continue
                }
                $isWsNode = $wsInfo.Packages.Contains($cm.Pkg)
                foreach ($dep in $cm.DepFps) {
                    if ($fpIndex.ContainsKey($dep.FpHex)) {
                        foreach ($depDir in $fpIndex[$dep.FpHex]) {
                            if ($liveSet.Add($depDir)) {
                                $bfsQueue.Enqueue($depDir)
                            }
                        }
                    } else {
                        # 工作区成员在局部 -p 构建或 build.rs 原地重跑时，下游尚未重编的单元仍可能记录旧指纹；
                        # 这些工作区最新单元已由 wsProdGroups Root 锁定保护，仅第三方依赖悬空才触发安全拦截。
                        $isExpectedWsEdge = $isWsNode -and $wsInfo.ProdCrateNames.Contains($dep.Name)
                        if (-not $isExpectedWsEdge) {
                            $unresolvedEdges++
                        }
                    }
                }
            }

            if ($liveSet.Count -eq 0) {
                Write-Warning "[prune] [$profile] 未找到工作区活跃根单元，出于安全考虑跳过 build/ 清理。"
            } elseif ($unresolvedEdges -gt 0 -and (-not $Force)) {
                Write-Warning "[prune] [$profile] 检测到 $unresolvedEdges 条未解析的依赖指纹边，已跳过 build/ 清理（可使用 -Force 强制继续）。"
            } else {
                foreach ($dirPath in $allHashDirs) {
                    if ($liveSet.Contains($dirPath)) {
                        continue
                    }
                    # 保护 5 秒内刚刚创建的无指纹目录，防并发竞态
                    if ($unindexedDirs.Contains($dirPath)) {
                        try {
                            $ageSec = ($nowUtc - [System.IO.Directory]::GetLastWriteTimeUtc($dirPath)).TotalSeconds
                            if ($ageSec -lt 5.0) {
                                continue
                            }
                        } catch {
                            continue
                        }
                    }
                    $freed = Remove-DirectorySafe -Path $dirPath -Simulate:$DryRun -LockedList ([ref]$lockedPaths)
                    $profileReclaimed += $freed
                    $profileDeletedDirs++
                }

                # 清理变空的包目录
                if (-not $DryRun) {
                    foreach ($pkgDir in @(Get-ChildItem -LiteralPath $buildRoot -Directory -ErrorAction SilentlyContinue)) {
                        $remaining = @(Get-ChildItem -LiteralPath $pkgDir.FullName -Force -ErrorAction SilentlyContinue)
                        if ($remaining.Count -eq 0) {
                            Remove-Item -LiteralPath $pkgDir.FullName -Force -ErrorAction SilentlyContinue
                        }
                    }
                }
            }
        }
    }

    # --- Phase B：incremental/ 智能去重 ---
    if (Test-Path -LiteralPath $incRoot -PathType Container) {
        $incDirs = @(Get-ChildItem -LiteralPath $incRoot -Directory -ErrorAction SilentlyContinue)
        if ($DropIncremental) {
            foreach ($d in $incDirs) {
                $freed = Remove-DirectorySafe -Path $d.FullName -Simulate:$DryRun -LockedList ([ref]$lockedPaths)
                $profileReclaimed += $freed
                $profileDeletedDirs++
            }
        } elseif ($incDirs.Count -gt 0) {
            $incGroups = @{}
            foreach ($d in $incDirs) {
                $crateName = $d.Name
                if ($d.Name -match '^(.+)-[0-9a-z]+$') {
                    $crateName = $Matches[1]
                }
                $hasObj = Test-HasObjectFile -DirPath $d.FullName
                $sessUtc = Get-IncrementalSessionTimeUtc -IncDirPath $d.FullName
                $isProd = $wsInfo.ProdCrateNames.Contains($crateName)

                $gKey = '{0}|{1}|{2}' -f $isProd, $crateName, $hasObj
                if (-not $incGroups.ContainsKey($gKey)) {
                    $incGroups[$gKey] = New-Object 'System.Collections.Generic.List[hashtable]'
                }
                $incGroups[$gKey].Add(@{
                    Name    = $d.Name
                    Path    = $d.FullName
                    Crate   = $crateName
                    IsProd  = $isProd
                    HasObj  = $hasObj
                    SessUtc = $sessUtc
                }) | Out-Null
            }

            foreach ($group in $incGroups.Values) {
                $sample = $group[0]
                $keepPath = $null

                if ($sample.IsProd) {
                    if ($sample.HasObj) {
                        # 生产 crate codegen 增量：优先保留调用方指定的最新主程序目录，否则保留最新 1 份
                        $preferred = @($group | Where-Object { $preferIncSet.Contains($_.Name) } | Sort-Object { $_.SessUtc } -Descending)
                        if ($preferred.Count -gt 0) {
                            $keepPath = $preferred[0].Path
                        } else {
                            $newest = $group | Sort-Object { $_.SessUtc } -Descending | Select-Object -First 1
                            $keepPath = $newest.Path
                        }
                    } elseif ($KeepCheckIncremental) {
                        $newest = $group | Sort-Object { $_.SessUtc } -Descending | Select-Object -First 1
                        $keepPath = $newest.Path
                    }
                } elseif ($KeepTests -and $sample.HasObj) {
                    $newest = $group | Sort-Object { $_.SessUtc } -Descending | Select-Object -First 1
                    $keepPath = $newest.Path
                }

                foreach ($item in $group) {
                    if ($null -ne $keepPath -and $item.Path -eq $keepPath) {
                        continue
                    }
                    $freed = Remove-DirectorySafe -Path $item.Path -Simulate:$DryRun -LockedList ([ref]$lockedPaths)
                    $profileReclaimed += $freed
                    $profileDeletedDirs++
                }
            }
        }
    }

    $totalReclaimedBytes += $profileReclaimed
    $totalDeletedDirs += $profileDeletedDirs

    if (-not $Quiet) {
        $afterEstimate = [math]::Max([long]0, $profileBefore - $profileReclaimed)
        $tag = if ($DryRun) { '[DryRun]' } else { '[已清理]' }
        Write-Host ("{0} [{1}] 删除 {2} 个冗余目录，释放 {3}（{4} -> {5}）" -f `
            $tag, $profile, $profileDeletedDirs, `
            (Format-ByteSize $profileReclaimed), `
            (Format-ByteSize $profileBefore), `
            (Format-ByteSize $afterEstimate)) -ForegroundColor Cyan
    }
}

$stopwatch.Stop()
$totalAfterBytes = [math]::Max([long]0, $totalBeforeBytes - $totalReclaimedBytes)
$summaryTag = if ($DryRun) { '[prune DryRun]' } else { '[prune 完成]' }

if ($Quiet) {
    if ($totalDeletedDirs -gt 0 -or $DryRun) {
        Write-Host ("{0} 删除 {1} 个目录，释放 {2}（当前 {3}，耗时 {4:N1}s）" -f `
            $summaryTag, $totalDeletedDirs, `
            (Format-ByteSize $totalReclaimedBytes), `
            (Format-ByteSize $totalAfterBytes), `
            $stopwatch.Elapsed.TotalSeconds) -ForegroundColor Green
    } else {
        Write-Host ("{0} 无需清理（当前 {1}，耗时 {2:N1}s）" -f `
            $summaryTag, (Format-ByteSize $totalAfterBytes), $stopwatch.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    }
} else {
    Write-Host ("{0} 合计删除 {1} 个目录，释放 {2}（总计 {3} -> {4}，耗时 {5:N1}s）" -f `
        $summaryTag, $totalDeletedDirs, `
        (Format-ByteSize $totalReclaimedBytes), `
        (Format-ByteSize $totalBeforeBytes), `
        (Format-ByteSize $totalAfterBytes), `
        $stopwatch.Elapsed.TotalSeconds) -ForegroundColor Green
}

if ($lockedPaths.Count -gt 0) {
    Write-Warning ("[prune] 有 {0} 个目录因文件被占用而跳过（请确认 uninstaller.exe 或 rust-analyzer 未占用），下次清理时会自动回收。" -f $lockedPaths.Count)
}

exit 0
