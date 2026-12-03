param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$tauriConfPath = Join-Path $repoRoot "src-tauri\tauri.conf.json"
$tauriConf = Get-Content -Path $tauriConfPath -Raw -Encoding UTF8 | ConvertFrom-Json
$version = $tauriConf.version
if ([string]::IsNullOrWhiteSpace($version)) {
    throw "Failed to read version from $tauriConfPath"
}

if (-not $SkipBuild) {
    Write-Host "Building LayNet release binary (pnpm tauri build --no-bundle)..."
    Push-Location $repoRoot
    try {
        & pnpm tauri build --no-bundle
        if ($LASTEXITCODE -ne 0) {
            throw "pnpm tauri build --no-bundle failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$mainExeSrc = Join-Path $repoRoot "src-tauri\target\release\laynet.exe"
$coreExeSrc = Join-Path $repoRoot "src-tauri\binaries\laynet-core-x86_64-pc-windows-msvc.exe"
$wintunSrc = Join-Path $repoRoot "src-tauri\binaries\wintun.dll"

foreach ($required in @($mainExeSrc, $coreExeSrc, $wintunSrc)) {
    if (-not (Test-Path -Path $required -PathType Leaf)) {
        throw "Required build artifact missing: $required"
    }
}

$releaseRoot = Join-Path $repoRoot "release"
$folderName = "LayNet-$version-portable"
$stageDir = Join-Path $releaseRoot $folderName
$zipPath = Join-Path $releaseRoot "LayNet-$version-win-x64-portable.zip"

if (Test-Path -Path $stageDir) {
    Remove-Item -Path $stageDir -Recurse -Force
}
if (Test-Path -Path $zipPath) {
    Remove-Item -Path $zipPath -Force
}

New-Item -Path $stageDir -ItemType Directory -Force | Out-Null

Copy-Item -Path $mainExeSrc -Destination (Join-Path $stageDir "LayNet.exe") -Force
Copy-Item -Path $coreExeSrc -Destination (Join-Path $stageDir "laynet-core.exe") -Force
Copy-Item -Path $wintunSrc -Destination (Join-Path $stageDir "wintun.dll") -Force

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$utf8Bom = [System.Text.UTF8Encoding]::new($true)

$flagContent = @(
    "# Keep this file to enable LayNet portable mode (stores data in ./data/)."
    "# Delete this file if you want LayNet to store data in %LOCALAPPDATA%\com.lay00.net."
) -join "`r`n"
[System.IO.File]::WriteAllText((Join-Path $stageDir "portable.flag"), $flagContent + "`r`n", $utf8NoBom)

$readmeContent = @(
    "LayNet $version 绿色便携版使用说明"
    "=================================="
    ""
    "1. 请先将压缩包内的全部文件完整解压到任意本地文件夹，切勿在压缩软件预览窗口中直接双击运行。"
    "2. 解压后双击 LayNet.exe 启动软件（请勿直接双击运行 laynet-core.exe）。"
    "3. 绿色便携模式：同目录保留 portable.flag 时，订阅、节点与运行时缓存会自动保存在同目录 data 文件夹内；整文件夹拷贝即可带走，删除即卸载不留配置残留。"
    "4. 如需开启 TUN 虚拟网卡全局代理，请在软件内点击 TUN 开关，并在弹出窗口中允许管理员 (UAC) 授权。"
    "5. Windows 10 / 11 通常已自带 Microsoft Edge WebView2 运行时；若较旧系统提示缺少 WebView2，按系统提示安装微软官方 Edge WebView2 运行时即可。"
) -join "`r`n"
[System.IO.File]::WriteAllText((Join-Path $stageDir "使用说明.txt"), $readmeContent + "`r`n", $utf8Bom)

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stageDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true,
    [System.Text.Encoding]::UTF8
)

$zipItem = Get-Item -Path $zipPath
$sizeMb = [Math]::Round($zipItem.Length / 1MB, 2)
$sha256 = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash

Write-Host ""
Write-Host "Portable package created:"
Write-Host "  Directory : $stageDir"
Write-Host "  Archive   : $zipPath"
Write-Host "  Size      : $sizeMb MB ($($zipItem.Length) bytes)"
Write-Host "  SHA256    : $sha256"
