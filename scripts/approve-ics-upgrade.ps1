# Owner, on YOUR Windows computer: approve one ICS update with your SSH key, in one command (PowerShell 5.1 or 7).
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.5                 # steps: bundle,install
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.5 install
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.10 install auto   # ALSO consent to automatic updates (once)
# Looks up the release's commit on GitHub itself, writes the approval line (valid 3 days, one-time nonce), signs it with
# $HOME\.ssh\id_ed25519 (or -Key <path>) using the built-in OpenSSH ssh-keygen, and prints ONE block to paste back to the operator.
#
# One-time setup (once, before the first approval):
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 setup [X.Y.Z]        # default: the newest release
# makes the SSH key if you have none and prints ONE command to run on the ICS host in your own terminal (same as approve-ics-upgrade.sh).
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive console instructions for the owner; the block to paste back is printed separately (PSScriptAnalyzer triage 2027-01-01)')]
param(
  [Parameter(Mandatory = $true, Position = 0)][string]$Version,
  [Parameter(Position = 1)][string]$Steps = '',
  [Parameter(Position = 2)][ValidateSet('', 'auto')][string]$Auto = '',
  [string]$Key = (Join-Path $HOME '.ssh\id_ed25519')
)
$ErrorActionPreference = 'Stop'
$repo = 'https://api.github.com/repos/agit8or1/office-unbound'
$verRx = '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$'
function Get-ReleaseCommit([string]$v) {
  try { $ref = Invoke-RestMethod "$repo/git/ref/tags/v$v" } catch { throw "release v$v not found on GitHub" }
  $c = $ref.object.sha
  if ($ref.object.type -eq 'tag') { $c = (Invoke-RestMethod "$repo/git/tags/$c").object.sha }
  if ($c -notmatch '^[0-9a-f]{40}$') { throw "could not read the commit of v$v" }
  return $c
}

if ($Version -eq 'setup') {
  $v = $Steps
  if (-not $v) { $v = ((Invoke-RestMethod "$repo/releases?per_page=1") | Select-Object -First 1).tag_name -replace '^v', '' }
  if ($v -notmatch $verRx) { throw 'could not find the newest release; name one: setup X.Y.Z' }
  $sha = Get-ReleaseCommit $v
  if (-not (Test-Path $Key)) {
    Write-Host "No SSH key at $Key yet: making one now. Choose a passphrase (it never leaves this computer)."
    & ssh-keygen -q -t ed25519 -f $Key
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen could not make the key' }
  }
  $parts = ((Get-Content "$Key.pub" -TotalCount 1) -split ' ')
  $pub = "$($parts[0]) $($parts[1])"
  if ($parts.Count -gt 2) { $c = $parts[2] -replace '[^A-Za-z0-9@._-]', ''; if ($c) { $pub += " $c" } }
  if ($pub -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,}( [A-Za-z0-9@._-]{1,100})?$') {
    throw "$Key.pub is not an ed25519, ecdsa or security-key public key"
  }
  Write-Host "Release v$v = commit $sha. Your public key: $(& ssh-keygen -l -f "$Key.pub")"
  Write-Host '----- run this ONE command on the ICS host, in your own terminal (it asks for your sudo password there) -----'
  $u = 'https://github.com/agit8or1/office-unbound.git'
  Write-Output ("sudo sh -c 'd=`$(mktemp -d) && cd `"`$d`" && git init -q && git fetch -q --depth 1 $u $sha && git checkout -q FETCH_HEAD && " +
    "test `"`$(git rev-parse HEAD)`" = $sha && test -f ics/deploy/privsep/install-upgrade-helper.sh && " +
    "bash ics/deploy/privsep/install-upgrade-helper.sh `"$pub`"; r=`$?; cd / && rm -rf `"`$d`"; exit `$r'")
  return
}

if ($Version -notmatch $verRx) { throw "not a version: $Version" }
if (-not $Steps) { $Steps = 'bundle,install' }
if ($Steps -notmatch '^(bundle|install|restart-nginx|restart-postgresql)(,(bundle|install|restart-nginx|restart-postgresql))*$') {
  throw 'steps must be among bundle, install, restart-nginx, restart-postgresql'
}
if (-not (Test-Path $Key)) { throw "no SSH key at $Key (use -Key, or run: approve-ics-upgrade.ps1 setup)" }
$sha = Get-ReleaseCommit $Version
$bytes = New-Object byte[] 16
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$nonce = -join ($bytes | ForEach-Object { $_.ToString('x2') })
$expires = (Get-Date).ToUniversalTime().AddDays(3).ToString('yyyy-MM-ddTHH:mm:ssZ')
$line = "office-unbound ics-upgrade v1 version=$Version commit=$sha steps=$Steps expires=$expires nonce=$nonce"
$dir = Join-Path ([System.IO.Path]::GetTempPath()) ("ou-approve-" + $nonce)
New-Item -ItemType Directory -Path $dir | Out-Null
try {
  $file = Join-Path $dir 'approval.txt'
  [System.IO.File]::WriteAllText($file, $line + "`n")
  Write-Host "Approving: $line"
  & ssh-keygen -q -Y sign -f $Key -n office-unbound-ics-upgrade $file
  if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen could not sign' }
  if ($Auto -eq 'auto') {
    # Automatic updates (owner decision 2026-12-23): afterwards the ICS installs every newer release tag on main by itself, with no
    # signature per update. Off: delete /etc/office-unbound/ics-upgrade-auto on the ICS (root).
    $cb = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($cb)
    $consent = 'office-unbound ics-auto-upgrade v1 enable nonce=' + (-join ($cb | ForEach-Object { $_.ToString('x2') }))
    $cfile = Join-Path $dir 'consent.txt'
    [System.IO.File]::WriteAllText($cfile, $consent + "`n")
    Write-Host 'Also consenting to AUTOMATIC updates from GitHub after this install (no signature per update; off: delete /etc/office-unbound/ics-upgrade-auto)'
    & ssh-keygen -q -Y sign -f $Key -n office-unbound-ics-upgrade $cfile
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen could not sign' }
  }
  Write-Host '----- paste everything below back to the operator -----'
  Write-Output $line
  Get-Content "$file.sig"
  if ($Auto -eq 'auto') { Write-Output $consent; Get-Content "$cfile.sig" }
} finally { Remove-Item -Recurse -Force $dir }
