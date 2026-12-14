# 断网保护实机采样。先取一次基线，再按固定间隔请求中立端点。
# 每个样本只归为「与基线相同」「失败」「泄漏」。输出里只有 IP 的哈希前缀和国家码，不打印 IP。
# 默认按哈希前缀比较：样本 IP 与基线不同即「泄漏」。-CountryOnly 退回只比国家码。
# 采样期间应把出口锁定到一个具体节点，否则自动择优换节点会被判成泄漏。
# 基线失败退出码 2，出现泄漏退出码 1，否则 0。端点可用 -Endpoint 替换。
param(
    [string]$Endpoint = "https://www.cloudflare.com/cdn-cgi/trace",
    [int]$IntervalMs = 200,
    [int]$Samples = 30,
    [string]$BaselineCountry = "",
    [switch]$CountryOnly
)

$ErrorActionPreference = "Continue"

function Get-TraceSample {
    param([string]$Url)
    $raw = & curl.exe --noproxy '*' --max-time 3 --silent --show-error $Url 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }
    $text = ($raw | Out-String)
    $ip = $null
    $loc = $null
    foreach ($line in ($text -split "\r?\n")) {
        if ($line -like "ip=*") { $ip = $line.Substring(3).Trim() }
        elseif ($line -like "loc=*") { $loc = $line.Substring(4).Trim().ToUpperInvariant() }
    }
    if ([string]::IsNullOrWhiteSpace($loc)) { return $null }
    if (-not $CountryOnly -and [string]::IsNullOrWhiteSpace($ip)) { return $null }
    [pscustomobject]@{ Ip = $ip; Country = $loc }
}

function Get-IpPrefix {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return "none" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Ip))
    } finally {
        $sha.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant().Substring(0, 8))
}

$baseline = Get-TraceSample -Url $Endpoint
if ($null -eq $baseline) {
    Write-Output "baseline=失败"
    exit 2
}
$baselineCountry = if ($BaselineCountry) { $BaselineCountry.ToUpperInvariant() } else { $baseline.Country }
$baselinePrefix = Get-IpPrefix -Ip $baseline.Ip
Write-Output ("baseline={0} country={1} expected={2}" -f $baselinePrefix, $baseline.Country, $baselineCountry)
if ($BaselineCountry -and $baseline.Country -ne $baselineCountry) {
    Write-Output ("baseline_mismatch actual={0} expected={1}" -f $baseline.Country, $baselineCountry)
    exit 1
}

$leaked = $false
for ($i = 1; $i -le $Samples; $i++) {
    Start-Sleep -Milliseconds $IntervalMs
    $sample = Get-TraceSample -Url $Endpoint
    if ($null -eq $sample) {
        Write-Output ("#{0} 失败" -f $i)
        continue
    }
    $prefix = Get-IpPrefix -Ip $sample.Ip
    $same = if ($CountryOnly) {
        $sample.Country -eq $baselineCountry
    } else {
        ($prefix -eq $baselinePrefix) -and ($sample.Country -eq $baselineCountry)
    }
    if ($same) {
        Write-Output ("#{0} 与基线相同 {1} {2}" -f $i, $prefix, $sample.Country)
    } else {
        Write-Output ("#{0} 泄漏 {1} {2}" -f $i, $prefix, $sample.Country)
        $leaked = $true
    }
}

if ($leaked) { exit 1 }
exit 0
