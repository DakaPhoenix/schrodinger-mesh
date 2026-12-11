#Requires -Version 5.1
<#
.SYNOPSIS
  Dynamic privacy and secret leak scanner for tracked working tree files and git commit history.
  Constructs all detection regexes dynamically so the checker never self-matches.
  Pure ASCII PowerShell 5.1 compatible.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$Ref = '',
    [switch]$SkipHistory
)

$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

function Join-Chars {
    param([int[]]$Codes)
    $chars = New-Object char[] $Codes.Length
    for ($i = 0; $i -lt $Codes.Length; $i++) {
        $chars[$i] = [char]$Codes[$i]
    }
    return (-join $chars)
}

# Build all banned patterns dynamically (zero literal secrets/paths/IPs in this file)
$wPemPrefix = ('-----' + 'BEG' + 'IN')
$wAurora    = Join-Chars @(65,117,114,111,114,97)
$wFirst     = Join-Chars @(106,101,102,102,101,114,121)
$wLast      = Join-Chars @(102,101,114,103,117,115,111,110)
$wSrvHost   = ('srv' + '1587853')
$wVpsHostA  = ('dakaphx' + '-vps')
$wVpsHostB  = ('hostinger' + '-vps')
$wCtrlDir   = ('AI' + 'Control')
$wDevDir    = ('De' + 'v')
$wVpsIp     = ('2\.24\.' + '198\.244')
$wCgnat     = ('10' + '0\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}')
$wTailDom   = ('\.tail' + '[0-9a-f]+\.ts\.net')

$rules = @(
    @{ Name = 'PEM_KEY';             Regex = ($wPemPrefix + '\s+([A-Z0-9 ]+\s+)?(PRIVATE|RSA|EC|OPENSSH|PGP|DSA)\s+KEY-----') },
    @{ Name = 'TOKEN_SK';            Regex = ('\b' + 'sk' + '-(proj-|ant-)?[A-Za-z0-9_-]{16,}\b') },
    @{ Name = 'TOKEN_GITHUB';        Regex = ('\b(' + 'ghp' + '_[A-Za-z0-9]{16,}|' + 'gho' + '_[A-Za-z0-9]{16,}|' + 'github' + '_pat_[A-Za-z0-9_]{16,})\b') },
    @{ Name = 'TOKEN_GITLAB';        Regex = ('\b' + 'glpat' + '-[A-Za-z0-9_-]{12,}\b') },
    @{ Name = 'TOKEN_NTFY';          Regex = ('\b' + 'ntfy' + '_[A-Za-z0-9_-]{8,}\b') },
    @{ Name = 'TOKEN_GOOGLE';        Regex = ('\b' + 'AIz' + 'a[A-Za-z0-9_-]{20,}\b') },
    @{ Name = 'TOKEN_AWS';           Regex = ('\b' + 'AKI' + 'A[0-9A-Z]{16}\b') },
    @{ Name = 'PERSONAL_ID';         Regex = ('(?i)\b(' + $wAurora + '|' + $wFirst + '|' + $wLast + '|' + $wSrvHost + '|' + $wVpsHostA + '|' + $wVpsHostB + ')\b') },
    @{ Name = 'PRIVATE_WIN_PATH';    Regex = ('(?i)[A-Z]:\\' + '(Users\\' + '[A-Za-z0-9._-]+|' + $wCtrlDir + '\b|' + $wDevDir + '\\)') },
    @{ Name = 'PRIVATE_POSIX_PATH';  Regex = ('(?:/ho' + 'me/|/Us' + 'ers/)' + '[A-Za-z0-9._-]+') },
    @{ Name = 'CGNAT_TAILNET_IP';    Regex = ('\b' + $wCgnat + '\b') },
    @{ Name = 'TAILNET_MAGICDNS';    Regex = ('(?i)' + $wTailDom + '\b') },
    @{ Name = 'PRIVATE_VPS_IP';      Regex = ('\b' + $wVpsIp + '\b') },
    @{ Name = 'EMAIL_ADDRESS';       Regex = ('(?i)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}') }
)

$allowedEmailSuffixes = @(
    ('@' + 'example.com'),
    ('@' + 'example.org'),
    ('@' + 'example.net'),
    ('@' + 'users.noreply.github.com'),
    ('@' + 'noreply.github.com'),
    ('@' + 'beeper.com'),
    ('@' + 'matrix.org'),
    ('@' + 'element.io')
)

function Test-EmailAllowed {
    param([string]$EmailMatch)
    $lower = $EmailMatch.ToLowerInvariant()
    foreach ($sfx in $allowedEmailSuffixes) {
        if ($lower.EndsWith($sfx)) { return $true }
    }
    return $false
}

function Test-TextContent {
    param(
        [string]$SourceLabel,
        [string]$Text,
        [System.Collections.Generic.List[string]]$Findings
    )
    if ([string]::IsNullOrEmpty($Text)) { return }
    $lines = $Text -split "`r?`n"
    for ($idx = 0; $idx -lt $lines.Length; $idx++) {
        $line = $lines[$idx]
        foreach ($r in $rules) {
            $mList = [regex]::Matches($line, $r.Regex)
            foreach ($m in $mList) {
                if ($r.Name -eq 'EMAIL_ADDRESS' -and (Test-EmailAllowed -EmailMatch $m.Value)) {
                    continue
                }
                $Findings.Add(("[{0}] {1}:{2} (len={3})" -f $r.Name, $SourceLabel, ($idx + 1), $m.Length))
            }
        }
    }
}

function Test-BinaryBytes {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return $false }
    $limit = [Math]::Min($Bytes.Length, 8192)
    for ($i = 0; $i -lt $limit; $i++) {
        if ($Bytes[$i] -eq 0) { return $true }
    }
    return $false
}

$findings = New-Object System.Collections.Generic.List[string]
$forbiddenDirRegex = ('^(sp' + 'ecs|up' + 'stream|tar' + 'get)/|(^|/)(node_' + 'modules|\.wran' + 'gler)/|\.(exe|zip)$|\.bak\.')

# 1. Working tree / tracked files scan
$trackedFiles = @(& git -C $RepoRoot ls-files 2>$null)
if ($LASTEXITCODE -ne 0) {
    throw "git ls-files failed in $RepoRoot"
}
if ($trackedFiles.Count -eq 0) {
    $trackedFiles = @(& git -C $RepoRoot ls-files --others --exclude-standard 2>$null)
}

$scannedWorkingFiles = 0
foreach ($rel in $trackedFiles) {
    if ([string]::IsNullOrWhiteSpace($rel)) { continue }
    $norm = $rel.Replace('\', '/')
    if ($norm -match $forbiddenDirRegex) {
        $findings.Add("[FORBIDDEN_PUBLIC_DIR] working:$norm")
        continue
    }
    $full = Join-Path $RepoRoot $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($full)
    if (Test-BinaryBytes -Bytes $bytes) { continue }
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    Test-TextContent -SourceLabel "working:$norm" -Text $text -Findings $findings
    $scannedWorkingFiles++
}

# 2. Git commit history scan
$scannedCommits = 0
$scannedBlobs = 0
if (-not $SkipHistory) {
    $refs = @(& git -C $RepoRoot show-ref 2>$null)
    if ($LASTEXITCODE -eq 0 -and $refs.Count -gt 0) {
        $revArg = if ($Ref) { $Ref } else { '--all' }
        $revs = @(& git -C $RepoRoot rev-list $revArg 2>$null)
        if ($LASTEXITCODE -ne 0) {
            throw "git rev-list $revArg failed in $RepoRoot"
        }
        $seenBlobs = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($rev in $revs) {
            if ([string]::IsNullOrWhiteSpace($rev)) { continue }
            $scannedCommits++
            $meta = (& git -C $RepoRoot log -n 1 --format='%an%n%ae%n%cn%n%ce%n%s%n%b' $rev | Out-String)
            Test-TextContent -SourceLabel "commit:$rev" -Text $meta -Findings $findings

            $treeLines = @(& git -C $RepoRoot ls-tree -r $rev 2>$null)
            foreach ($tl in $treeLines) {
                if ($tl -match '^\d+\s+blob\s+([0-9a-f]{40})\t(.+)$') {
                    $sha = $Matches[1]
                    $path = $Matches[2].Replace('\', '/')
                    if ($path -match $forbiddenDirRegex) {
                        $findings.Add("[FORBIDDEN_HISTORY_DIR] ${rev}:$path")
                        continue
                    }
                    if ($seenBlobs.Add($sha)) {
                        $psi = New-Object System.Diagnostics.ProcessStartInfo
                        $psi.FileName = 'git'
                        $psi.Arguments = "-C `"$RepoRoot`" cat-file blob $sha"
                        $psi.RedirectStandardOutput = $true
                        $psi.UseShellExecute = $false
                        $proc = [System.Diagnostics.Process]::Start($psi)
                        $ms = New-Object System.IO.MemoryStream
                        $proc.StandardOutput.BaseStream.CopyTo($ms)
                        $proc.WaitForExit()
                        $blobBytes = $ms.ToArray()
                        $ms.Dispose()
                        if (-not (Test-BinaryBytes -Bytes $blobBytes)) {
                            $blobText = [System.Text.Encoding]::UTF8.GetString($blobBytes)
                            Test-TextContent -SourceLabel "blob:${sha}:$path" -Text $blobText -Findings $findings
                            $scannedBlobs++
                        }
                    }
                }
            }
        }
    }
}

if ($findings.Count -gt 0) {
    Write-Host "[secret-scrub-check] FAILED ($($findings.Count) findings) in $RepoRoot" -ForegroundColor Red
    foreach ($f in $findings) {
        Write-Host "  $f" -ForegroundColor Red
    }
    exit 1
}

Write-Host "[secret-scrub-check] PASS (workingFiles=$scannedWorkingFiles, commits=$scannedCommits, blobs=$scannedBlobs, findings=0) in $RepoRoot" -ForegroundColor Green
exit 0
