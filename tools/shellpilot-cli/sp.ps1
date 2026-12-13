<#
.SYNOPSIS
ShellPilot CLI (sp.ps1) — Zero-dependency Windows PowerShell client for OmniPulse / ShellPilot CLI API.
Source: https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/shellpilot-cli
#>
param(
    [Parameter(Position = 0)]
    [string]$Command = "help",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest = @()
)

$ErrorActionPreference = "Stop"
$ConfigPath = if ($env:SP_CONFIG) { $env:SP_CONFIG } else { Join-Path $HOME ".config\shellpilot\cli.env" }

function Load-SpConfig {
    $url = $env:SP_URL
    $tok = $env:SP_TOKEN
    if (Test-Path -LiteralPath $ConfigPath) {
        foreach ($rawLine in (Get-Content -LiteralPath $ConfigPath -ErrorAction SilentlyContinue)) {
            $line = $rawLine.Trim()
            if (-not $line -or $line.StartsWith("#")) { continue }
            if ($line.StartsWith("SP_URL=") -and -not $url) {
                $url = $line.Substring(7).Trim().Trim('"').Trim("'")
            } elseif ($line.StartsWith("SP_TOKEN=") -and -not $tok) {
                $tok = $line.Substring(9).Trim().Trim('"').Trim("'")
            }
        }
    }
    return @{
        Url = if ($url) { $url.TrimEnd("/") } else { "" }
        Token = if ($tok) { $tok } else { "" }
    }
}

function Require-SpConfig {
    $cfg = Load-SpConfig
    if (-not $cfg.Url -or -not $cfg.Token) {
        [Console]::Error.WriteLine("ShellPilot CLI is not configured yet.")
        [Console]::Error.WriteLine("Expected config file: $ConfigPath (or env SP_URL / SP_TOKEN).")
        [Console]::Error.WriteLine("Run 'sp.ps1 init' in your own terminal, or paste the one-line init command from OmniPulse / ShellPilot -> MCP -> CLI.")
        [Console]::Error.WriteLine("Do NOT paste SP_TOKEN into AI chat history.")
        exit 78
    }
    return $cfg
}

function Invoke-SpApi {
    param(
        [string]$Method,
        [string]$Endpoint,
        [object]$Body = $null,
        [int]$TimeoutSec = 120
    )
    $cfg = Require-SpConfig
    $headers = @{
        "Authorization" = "Bearer $($cfg.Token)"
        "Accept" = "application/json"
    }
    $params = @{
        Uri = "$($cfg.Url)$Endpoint"
        Method = $Method
        Headers = $headers
        TimeoutSec = $TimeoutSec
    }
    if ($null -ne $Body) {
        $params["ContentType"] = "application/json; charset=utf-8"
        $jsonBody = if ($Body -is [string]) { $Body } else { ($Body | ConvertTo-Json -Depth 12 -Compress) }
        $params["Body"] = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)
    }
    try {
        return Invoke-RestMethod @params
    } catch {
        $msg = $_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            try {
                $errObj = $_.ErrorDetails.Message | ConvertFrom-Json
                if ($errObj.error) { $msg = $errObj.error }
            } catch {
                $msg = $_.ErrorDetails.Message
            }
        }
        [Console]::Error.WriteLine("sp error: $msg")
        exit 1
    }
}

function Print-Help {
@"
ShellPilot CLI (sp.ps1) — Stateless SSH automation wrapper
Config file: $ConfigPath (override with SP_CONFIG, or env SP_URL / SP_TOKEN)

Commands:
  sp.ps1 init                                                   Interactive local setup (user-only ACL)
  sp.ps1 check [--json]                                         Verify connection and active permissions
  sp.ps1 hosts [--json]                                         List authorized hosts
  sp.ps1 exec <host> "<cmd>" [--timeout N] [--json]             Execute command (preserves remote exit code)
  sp.ps1 batch --json-input '<json>' [--json]                   Run up to 16 commands in parallel
  sp.ps1 read <host> <path> [--offset N] [--limit N] [--json]   Read remote text file
  sp.ps1 write <host> <path> --file <path> [--apply --expected-hash H] [--json]
  sp.ps1 metrics [host] [--json]                                Fetch real-time metrics
  sp.ps1 diagnose <host> [area] [--unit U] [--json]             One-shot diagnostics
  sp.ps1 logs <host> <unit> [--lines N] [--since S] [--json]    Query systemd service logs
"@ | Write-Output
}

switch ($Command.ToLowerInvariant()) {
    "init" {
        Write-Host "ShellPilot CLI Interactive Setup (credentials stay local in $ConfigPath)"
        $inUrl = (Read-Host "CLI Endpoint URL (SP_URL)").Trim().TrimEnd("/")
        if (-not $inUrl) { [Console]::Error.WriteLine("SP_URL cannot be empty"); exit 2 }
        $secTok = Read-Host "CLI Token (SP_TOKEN, spcli_..., input hidden)" -AsSecureString
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secTok)
        try { $inTok = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr).Trim() } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if (-not $inTok) { [Console]::Error.WriteLine("SP_TOKEN cannot be empty"); exit 2 }
        $parent = Split-Path -Parent $ConfigPath
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
        Set-Content -LiteralPath $ConfigPath -Value @("SP_URL=$inUrl", "SP_TOKEN=$inTok") -Encoding UTF8
        try {
            & icacls $ConfigPath /inheritance:r /grant:r "${env:USERNAME}:(R,W)" | Out-Null
        } catch {}
        Write-Host "Saved credentials to $ConfigPath. Verifying connection..."
        $env:SP_URL = $inUrl
        $env:SP_TOKEN = $inTok
        $res = Invoke-SpApi -Method "GET" -Endpoint "/check"
        $expStr = if ($res.expiresAt) { "expiresAt=$($res.expiresAt)" } else { "no-expiry" }
        Write-Output "OK | token=$($res.tokenName) | mode=$($res.mode) | hosts=$($res.hostsCount) | $expStr"
    }
    "check" {
        $wantJson = $Rest -contains "--json"
        $res = Invoke-SpApi -Method "GET" -Endpoint "/check"
        if ($wantJson) {
            $res | ConvertTo-Json -Depth 10
        } else {
            $expStr = if ($res.expiresAt) { "expiresAt=$($res.expiresAt)" } else { "no-expiry" }
            Write-Output "OK | token=$($res.tokenName) | mode=$($res.mode) | hosts=$($res.hostsCount) | $expStr"
        }
    }
    "hosts" {
        $wantJson = $Rest -contains "--json"
        $res = Invoke-SpApi -Method "GET" -Endpoint "/hosts"
        if ($wantJson) {
            $res | ConvertTo-Json -Depth 10
        } else {
            if (-not $res.hosts -or $res.hosts.Count -eq 0) {
                Write-Output "(no authorized hosts)"
            } else {
                foreach ($h in $res.hosts) {
                    $u = if ($h.username) { $h.username } else { "root" }
                    $p = if ($h.port) { $h.port } else { 22 }
                    Write-Output "$($h.id)`t$($h.name)`t${u}@$($h.host):${p}`t$($h.group)"
                }
            }
        }
    }
    "exec" {
        if ($Rest.Count -lt 2) { [Console]::Error.WriteLine('usage: sp.ps1 exec <host> "<cmd>" [--timeout N] [--max-output N] [--json]'); exit 2 }
        $body = @{ host = $Rest[0]; command = $Rest[1] }
        $wantJson = $false
        for ($i = 2; $i -lt $Rest.Count; $i++) {
            switch ($Rest[$i]) {
                "--timeout" { $body["timeout"] = [int]$Rest[++$i] }
                "--max-output" { $body["maxOutput"] = [int]$Rest[++$i] }
                "--json" { $wantJson = $true }
                default { [Console]::Error.WriteLine("unknown option: $($Rest[$i])"); exit 2 }
            }
        }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/exec" -Body $body -TimeoutSec 630
        if ($wantJson) {
            $res | ConvertTo-Json -Depth 10
            exit 0
        }
        $r = $res.result
        if ($r.stdout) { [Console]::Out.Write($r.stdout) }
        if ($r.stderr) { [Console]::Error.Write($r.stderr) }
        exit ([int]$r.exitCode)
    }
    "batch" {
        $raw = ""
        for ($i = 0; $i -lt $Rest.Count; $i++) {
            if ($Rest[$i] -eq "--json-input") { $raw = $Rest[++$i] }
        }
        if (-not $raw) { [Console]::Error.WriteLine("usage: sp.ps1 batch --json-input '[{...}]'"); exit 2 }
        $parsed = $raw | ConvertFrom-Json
        $body = if ($parsed -is [System.Array]) { @{ commands = $parsed } } else { $parsed }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/batch" -Body $body -TimeoutSec 630
        $res | ConvertTo-Json -Depth 12
    }
    "read" {
        if ($Rest.Count -lt 2) { [Console]::Error.WriteLine("usage: sp.ps1 read <host> <remote_path> [--offset N] [--limit N] [--json]"); exit 2 }
        $body = @{ host = $Rest[0]; path = $Rest[1] }
        $wantJson = $false
        for ($i = 2; $i -lt $Rest.Count; $i++) {
            switch ($Rest[$i]) {
                "--offset" { $body["offset"] = [int64]$Rest[++$i] }
                "--limit" { $body["limit"] = [int]$Rest[++$i] }
                "--json" { $wantJson = $true }
            }
        }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/read" -Body $body
        if ($wantJson) { $res | ConvertTo-Json -Depth 10 } else { [Console]::Out.Write($res.result.content) }
    }
    "write" {
        if ($Rest.Count -lt 2) { [Console]::Error.WriteLine("usage: sp.ps1 write <host> <remote_path> --file <local_path> [--apply --expected-hash H] [--json]"); exit 2 }
        $filePath = ""
        $apply = $false
        $expectedHash = ""
        for ($i = 2; $i -lt $Rest.Count; $i++) {
            switch ($Rest[$i]) {
                "--file" { $filePath = $Rest[++$i] }
                "--apply" { $apply = $true }
                "--expected-hash" { $expectedHash = $Rest[++$i] }
            }
        }
        if (-not $filePath -or -not (Test-Path -LiteralPath $filePath)) { [Console]::Error.WriteLine("missing or invalid --file"); exit 2 }
        $content = Get-Content -LiteralPath $filePath -Raw -Encoding UTF8
        $body = @{ host = $Rest[0]; path = $Rest[1]; content = $content; preview = (-not $apply) }
        if ($expectedHash) { $body["expectedHash"] = $expectedHash }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/write" -Body $body
        $res | ConvertTo-Json -Depth 10
    }
    "metrics" {
        $hostArg = ""
        foreach ($arg in $Rest) {
            if ($arg -ne "--json" -and -not $hostArg) { $hostArg = $arg }
        }
        $body = if ($hostArg) { @{ host = $hostArg } } else { @{} }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/metrics" -Body $body
        $res | ConvertTo-Json -Depth 10
    }
    "diagnose" {
        if ($Rest.Count -lt 1) { [Console]::Error.WriteLine("usage: sp.ps1 diagnose <host> [area] [--unit U] [--json]"); exit 2 }
        $body = @{ host = $Rest[0]; area = "overview" }
        $wantJson = $false
        $idx = 1
        if ($Rest.Count -gt 1 -and -not $Rest[1].StartsWith("--")) { $body["area"] = $Rest[1]; $idx = 2 }
        for ($i = $idx; $i -lt $Rest.Count; $i++) {
            switch ($Rest[$i]) {
                "--unit" { $body["unit"] = $Rest[++$i] }
                "--json" { $wantJson = $true }
            }
        }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/diagnose" -Body $body
        if ($wantJson) { $res | ConvertTo-Json -Depth 10 } else {
            if ($res.result.stdout) { [Console]::Out.Write($res.result.stdout) }
            if ($res.result.stderr) { [Console]::Error.Write($res.result.stderr) }
        }
    }
    "logs" {
        if ($Rest.Count -lt 2) { [Console]::Error.WriteLine("usage: sp.ps1 logs <host> <unit> [--lines N] [--since S] [--json]"); exit 2 }
        $body = @{ host = $Rest[0]; unit = $Rest[1] }
        $wantJson = $false
        for ($i = 2; $i -lt $Rest.Count; $i++) {
            switch ($Rest[$i]) {
                "--lines" { $body["lines"] = [int]$Rest[++$i] }
                "--since" { $body["since"] = $Rest[++$i] }
                "--json" { $wantJson = $true }
            }
        }
        $res = Invoke-SpApi -Method "POST" -Endpoint "/logs" -Body $body
        if ($wantJson) { $res | ConvertTo-Json -Depth 10 } else {
            if ($res.result.stdout) { [Console]::Out.Write($res.result.stdout) }
            if ($res.result.stderr) { [Console]::Error.Write($res.result.stderr) }
        }
    }
    default { Print-Help }
}
