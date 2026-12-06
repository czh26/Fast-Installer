<#
.SYNOPSIS
    Fast-Uninstaller 统一编译与自动瘦身入口脚本。

.DESCRIPTION
    直接调用原生 cargo.exe（完整保留终端颜色与进度条），在编译或测试成功后自动执行
    scripts/prune-target.ps1 清理历史旧哈希、测试残留与冗余增量缓存，同时保留完整
    debug = 2 调试符号与最新第三方依赖热缓存。

.EXAMPLE
    .\scripts\build.ps1 dev
    .\scripts\build.ps1 dev -p uninstaller
    .\scripts\build.ps1 test
    .\scripts\build.ps1 test -KeepTests -p uninstaller --test unlock_ui_test
    .\scripts\build.ps1 clippy
    .\scripts\build.ps1 release
    .\scripts\build.ps1 release-shell
    .\scripts\build.ps1 release-all -DropReleaseIntermediate
    .\scripts\build.ps1 prune -DryRun
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$pruneScript = Join-Path $PSScriptRoot 'prune-target.ps1'

function Show-Usage {
    Write-Host @'
用法：.\scripts\build.ps1 <子命令> [包装开关] [Cargo 额外参数...]

常用子命令：
  dev | build       开发编译（cargo build），完成后自动瘦身 target/debug
  run               编译并运行（cargo run），退出后自动瘦身 target/debug
  test              运行测试（默认 --workspace），通过后自动清理测试产物与冗余缓存
  check             静态检查（默认 --workspace --all-targets），完成后瘦身 target/debug
  clippy            Clippy 检查（默认 --workspace --all-targets -- -D warnings）
  release           编译发布版主程序（cargo build --release -p uninstaller）
  release-shell     编译 Win11 外壳扩展 DLL（--profile release-shell）
  release-all       同时编译 release 与 release-shell，并瘦身对应目录
  cargo <args...>   透传任意原生 cargo 命令，按参数自动识别 profile 并瘦身
  prune             仅执行一次智能清理（支持 -DryRun / -Profiles / -KeepTests 等）
  help              显示本帮助信息

包装开关（区分完整开关名，不会与 cargo 的 -p/-r 等短参数冲突）：
  -KeepTests                保留各测试目标最新 1 份产物与增量（密集调测试时使用）
  -KeepCheckIncremental     保留 check/clippy 增量目录最新 1 份
  -DropIncremental          清空目标 profile 下全部 incremental/（仍保留 build/ 依赖缓存）
  -DropReleaseIntermediate  清理 release / release-shell 的 build/ 中间目录，仅留最终产物
  -NoPrune                  本次仅执行 cargo，跳过自动清理
  -DryRunPrune              编译完成后仅模拟预览清理结果，不实际删除
  -PruneOnFailure           即使 cargo 返回非 0 也执行清理
  -TargetDir <路径>         指定自定义 target 目录（默认使用 CARGO_TARGET_DIR 或 .\target）
  -Profiles <p1,p2>         仅 prune 子命令使用：指定清理的 profile 列表
  -DryRun                   仅 prune 子命令使用：模拟预览，不实际删除
  -Force                    仅 prune 子命令使用：忽略未解析依赖边警告强制清理
  -Quiet                    仅输出单行清理摘要

示例：
  .\scripts\build.ps1 dev -p uninstaller
  .\scripts\build.ps1 test -p uninstaller-core --lib
  .\scripts\build.ps1 release-all -DropReleaseIntermediate
  .\scripts\build.ps1 prune -DryRun
'@
}

function Resolve-TargetDirPath {
    param([string]$Override)
    if (-not [string]::IsNullOrWhiteSpace($Override)) {
        return [System.IO.Path]::GetFullPath($Override)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        return [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $repoRoot 'target'))
}

function Get-LatestProdIncrementalSnapshot {
    param(
        [string]$TargetDirPath,
        [string]$ProfileName = 'debug'
    )
    $result = New-Object 'System.Collections.Generic.List[string]'
    $incRoot = Join-Path (Join-Path $TargetDirPath $ProfileName) 'incremental'
    if (-not (Test-Path -LiteralPath $incRoot -PathType Container)) {
        return $result.ToArray()
    }

    $byCrate = @{}
    foreach ($d in @(Get-ChildItem -LiteralPath $incRoot -Directory -ErrorAction SilentlyContinue)) {
        $crate = $d.Name
        if ($d.Name -match '^(.+)-[0-9a-z]+$') {
            $crate = $Matches[1]
        }
        # 仅关注包含 .o 的 codegen 增量目录
        $hasObj = $false
        try {
            $stack = New-Object 'System.Collections.Generic.Stack[string]'
            $stack.Push($d.FullName)
            while ($stack.Count -gt 0 -and (-not $hasObj)) {
                $cur = $stack.Pop()
                foreach ($f in [System.IO.Directory]::EnumerateFiles($cur, '*.o')) {
                    $hasObj = $true
                    break
                }
                if (-not $hasObj) {
                    foreach ($sub in [System.IO.Directory]::EnumerateDirectories($cur)) {
                        $stack.Push($sub)
                    }
                }
            }
        } catch {
            continue
        }
        if (-not $hasObj) {
            continue
        }

        $sessUtc = $d.LastWriteTimeUtc
        try {
            foreach ($s in [System.IO.Directory]::EnumerateDirectories($d.FullName, 's-*')) {
                $t = [System.IO.Directory]::GetLastWriteTimeUtc($s)
                if ($t -gt $sessUtc) {
                    $sessUtc = $t
                }
            }
        } catch {
            # 使用目录时间
        }

        if ((-not $byCrate.ContainsKey($crate)) -or ($sessUtc -gt $byCrate[$crate].Time)) {
            $byCrate[$crate] = @{ Name = $d.Name; Time = $sessUtc }
        }
    }

    foreach ($v in $byCrate.Values) {
        $result.Add($v.Name) | Out-Null
    }
    return $result.ToArray()
}

function Detect-ProfileFromCargoArgs {
    param(
        [string[]]$CargoArgList,
        [string]$DefaultProfile = 'debug'
    )
    for ($i = 0; $i -lt $CargoArgList.Count; $i++) {
        $a = $CargoArgList[$i]
        if ($a -eq '--') {
            break
        }
        if ($a -eq '--release' -or $a -eq '-r') {
            return 'release'
        }
        if ($a -eq '--profile' -and ($i + 1) -lt $CargoArgList.Count) {
            $p = $CargoArgList[$i + 1]
            if ($p -eq 'dev') {
                return 'debug'
            }
            return $p
        }
        if ($a -like '--profile=*') {
            $p = $a.Substring('--profile='.Length)
            if ($p -eq 'dev') {
                return 'debug'
            }
            return $p
        }
    }
    return $DefaultProfile
}

function Test-HasAnyFlag {
    param(
        [string[]]$ArgList,
        [string[]]$Flags
    )
    foreach ($a in $ArgList) {
        if ($a -eq '--') {
            break
        }
        foreach ($f in $Flags) {
            if ($a -eq $f -or $a -like ($f + '=*')) {
                return $true
            }
        }
    }
    return $false
}

$script:LastCargoExitCode = 0

function Invoke-CargoCommand {
    param([string[]]$CargoArgList)
    Write-Host ("> cargo {0}" -f ($CargoArgList -join ' ')) -ForegroundColor DarkCyan
    Push-Location -LiteralPath $repoRoot
    try {
        # 直接透传 cargo 的 stdout/stderr，避免被 PowerShell 函数返回值吞掉或污染退出码
        & cargo @CargoArgList
        $script:LastCargoExitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
}

function Invoke-Prune {
    param(
        [string[]]$TargetProfiles,
        [hashtable]$Options,
        [string[]]$PreferIncDirs = @()
    )
    $pruneParams = @{}
    if (-not [string]::IsNullOrWhiteSpace($Options.TargetDir)) {
        $pruneParams['TargetDir'] = $Options.TargetDir
    }
    if ($TargetProfiles.Count -gt 0) {
        $pruneParams['Profiles'] = $TargetProfiles
    }
    if ($Options.KeepTests) {
        $pruneParams['KeepTests'] = $true
    }
    if ($Options.KeepCheckIncremental) {
        $pruneParams['KeepCheckIncremental'] = $true
    }
    if ($Options.DropIncremental) {
        $pruneParams['DropIncremental'] = $true
    }
    if ($Options.DropReleaseIntermediate) {
        $pruneParams['DropReleaseIntermediate'] = $true
    }
    if ($Options.DryRun -or $Options.DryRunPrune) {
        $pruneParams['DryRun'] = $true
    }
    if ($Options.Force) {
        $pruneParams['Force'] = $true
    }
    if ($Options.Quiet) {
        $pruneParams['Quiet'] = $true
    }
    if ($PreferIncDirs.Count -gt 0) {
        $pruneParams['PreferIncrementalDirs'] = $PreferIncDirs
    }

    & $pruneScript @pruneParams
}

# 使用原始 $args 解析，避免 PowerShell 对短参数（如 cargo 的 -p/-r）产生前缀歧义拦截
$rawArgs = @($args)
if ($rawArgs.Count -eq 0) {
    Show-Usage
    exit 0
}

$command = ([string]$rawArgs[0]).ToLowerInvariant()
if ($command -in @('help', '-h', '--help', '/?')) {
    Show-Usage
    exit 0
}

$options = @{
    KeepTests               = $false
    KeepCheckIncremental    = $false
    DropIncremental         = $false
    DropReleaseIntermediate = $false
    NoPrune                 = $false
    DryRunPrune             = $false
    PruneOnFailure          = $false
    DryRun                  = $false
    Force                   = $false
    Quiet                   = $false
    TargetDir               = ''
    Profiles                = @()
}

$passThrough = New-Object 'System.Collections.Generic.List[string]'
$stopWrapperParse = $false

for ($i = 1; $i -lt $rawArgs.Count; $i++) {
    $tok = [string]$rawArgs[$i]
    $matched = $false
    if (-not $stopWrapperParse) {
        if ($tok -eq '--') {
            $stopWrapperParse = $true
            $passThrough.Add($tok) | Out-Null
            continue
        }
        switch ($tok.ToLowerInvariant()) {
            '-keeptests'               { $options.KeepTests = $true; $matched = $true; break }
            '-keepcheckincremental'    { $options.KeepCheckIncremental = $true; $matched = $true; break }
            '-dropincremental'         { $options.DropIncremental = $true; $matched = $true; break }
            '-dropreleaseintermediate' { $options.DropReleaseIntermediate = $true; $matched = $true; break }
            '-noprune'                 { $options.NoPrune = $true; $matched = $true; break }
            '-dryrunprune'             { $options.DryRunPrune = $true; $matched = $true; break }
            '-pruneonfailure'          { $options.PruneOnFailure = $true; $matched = $true; break }
            '-dryrun'                  { $options.DryRun = $true; $matched = $true; break }
            '-force'                   { $options.Force = $true; $matched = $true; break }
            '-quiet'                   { $options.Quiet = $true; $matched = $true; break }
            '-targetdir' {
                if (($i + 1) -lt $rawArgs.Count) {
                    $i++
                    $options.TargetDir = [string]$rawArgs[$i]
                    $matched = $true
                } else {
                    Write-Error '参数 -TargetDir 缺少路径值。'
                    exit 2
                }
                break
            }
            '-profiles' {
                if (($i + 1) -lt $rawArgs.Count) {
                    $i++
                    $val = $rawArgs[$i]
                    if ($val -is [System.Array]) {
                        $options.Profiles = @($val | ForEach-Object { [string]$_ })
                    } else {
                        $options.Profiles = @(([string]$val).Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
                    }
                    $matched = $true
                } else {
                    Write-Error '参数 -Profiles 缺少 profile 名称。'
                    exit 2
                }
                break
            }
        }
    }
    if (-not $matched) {
        $passThrough.Add($tok) | Out-Null
    }
}

$extra = $passThrough.ToArray()

if ($command -eq 'prune') {
    if ($extra.Count -gt 0) {
        Write-Warning ("prune 子命令忽略未识别参数：{0}" -f ($extra -join ' '))
    }
    Invoke-Prune -TargetProfiles $options.Profiles -Options $options
    exit $LASTEXITCODE
}

$resolvedTargetDir = Resolve-TargetDirPath -Override $options.TargetDir
$exitCode = 0
$profilesToPrune = New-Object 'System.Collections.Generic.List[string]'
$preferIncDirs = @()

switch ($command) {
    { $_ -in @('dev', 'build') } {
        $cmdArgs = @('build') + $extra
        Invoke-CargoCommand -CargoArgList $cmdArgs
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add((Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug')) | Out-Null
    }
    'run' {
        $cmdArgs = @('run') + $extra
        Invoke-CargoCommand -CargoArgList $cmdArgs
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add((Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug')) | Out-Null
    }
    'test' {
        $targetProfile = Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug'
        $preferIncDirs = Get-LatestProdIncrementalSnapshot -TargetDirPath $resolvedTargetDir -ProfileName $targetProfile
        $cmdArgs = New-Object 'System.Collections.Generic.List[string]'
        $cmdArgs.Add('test') | Out-Null
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('-p', '--package', '--workspace', '--manifest-path'))) {
            $cmdArgs.Add('--workspace') | Out-Null
        }
        foreach ($e in $extra) { $cmdArgs.Add($e) | Out-Null }
        Invoke-CargoCommand -CargoArgList $cmdArgs.ToArray()
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add($targetProfile) | Out-Null
    }
    'check' {
        $cmdArgs = New-Object 'System.Collections.Generic.List[string]'
        $cmdArgs.Add('check') | Out-Null
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('-p', '--package', '--workspace', '--manifest-path'))) {
            $cmdArgs.Add('--workspace') | Out-Null
        }
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('--all-targets', '--lib', '--bins', '--bin', '--tests', '--test'))) {
            $cmdArgs.Add('--all-targets') | Out-Null
        }
        foreach ($e in $extra) { $cmdArgs.Add($e) | Out-Null }
        Invoke-CargoCommand -CargoArgList $cmdArgs.ToArray()
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add((Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug')) | Out-Null
    }
    'clippy' {
        $cmdArgs = New-Object 'System.Collections.Generic.List[string]'
        $cmdArgs.Add('clippy') | Out-Null
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('-p', '--package', '--workspace', '--manifest-path'))) {
            $cmdArgs.Add('--workspace') | Out-Null
        }
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('--all-targets', '--lib', '--bins', '--bin', '--tests', '--test'))) {
            $cmdArgs.Add('--all-targets') | Out-Null
        }
        $hasDoubleDash = $false
        foreach ($e in $extra) {
            if ($e -eq '--') { $hasDoubleDash = $true }
            $cmdArgs.Add($e) | Out-Null
        }
        if (-not $hasDoubleDash) {
            $cmdArgs.Add('--') | Out-Null
            $cmdArgs.Add('-D') | Out-Null
            $cmdArgs.Add('warnings') | Out-Null
        }
        Invoke-CargoCommand -CargoArgList $cmdArgs.ToArray()
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add((Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug')) | Out-Null
    }
    'release' {
        $cmdArgs = New-Object 'System.Collections.Generic.List[string]'
        $cmdArgs.Add('build') | Out-Null
        $cmdArgs.Add('--release') | Out-Null
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('-p', '--package', '--workspace'))) {
            $cmdArgs.Add('-p') | Out-Null
            $cmdArgs.Add('uninstaller') | Out-Null
        }
        foreach ($e in $extra) { $cmdArgs.Add($e) | Out-Null }
        Invoke-CargoCommand -CargoArgList $cmdArgs.ToArray()
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add('release') | Out-Null
    }
    'release-shell' {
        $cmdArgs = New-Object 'System.Collections.Generic.List[string]'
        $cmdArgs.Add('build') | Out-Null
        if (-not (Test-HasAnyFlag -ArgList $extra -Flags @('-p', '--package', '--workspace'))) {
            $cmdArgs.Add('-p') | Out-Null
            $cmdArgs.Add('uninstaller-shell') | Out-Null
        }
        $cmdArgs.Add('--profile') | Out-Null
        $cmdArgs.Add('release-shell') | Out-Null
        foreach ($e in $extra) { $cmdArgs.Add($e) | Out-Null }
        Invoke-CargoCommand -CargoArgList $cmdArgs.ToArray()
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add('release-shell') | Out-Null
    }
    'release-all' {
        Invoke-CargoCommand -CargoArgList (@('build', '--release', '-p', 'uninstaller') + $extra)
        $exitCode = $script:LastCargoExitCode
        if ($exitCode -eq 0) {
            Invoke-CargoCommand -CargoArgList (@('build', '-p', 'uninstaller-shell', '--profile', 'release-shell') + $extra)
            $exitCode = $script:LastCargoExitCode
        }
        $profilesToPrune.Add('release') | Out-Null
        $profilesToPrune.Add('release-shell') | Out-Null
    }
    'cargo' {
        if ($extra.Count -eq 0) {
            Write-Error 'cargo 子命令后必须提供具体的 cargo 参数（例如：.\scripts\build.ps1 cargo build -p uninstaller）。'
            exit 2
        }
        Invoke-CargoCommand -CargoArgList $extra
        $exitCode = $script:LastCargoExitCode
        $profilesToPrune.Add((Detect-ProfileFromCargoArgs -CargoArgList $extra -DefaultProfile 'debug')) | Out-Null
    }
    default {
        Write-Error ("未知子命令：{0}。运行 .\scripts\build.ps1 help 查看用法。" -f $command)
        exit 2
    }
}

if (-not $options.NoPrune) {
    if ($exitCode -eq 0 -or $options.PruneOnFailure) {
        Invoke-Prune -TargetProfiles $profilesToPrune.ToArray() -Options $options -PreferIncDirs $preferIncDirs
    } else {
        Write-Host ("[build] cargo 退出码为 {0}，已跳过自动清理（保留现场便于排查；可加 -PruneOnFailure 强制清理）。" -f $exitCode) -ForegroundColor Yellow
    }
}

exit $exitCode
