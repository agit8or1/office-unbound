# Owner, on YOUR Windows computer: approve one ICS update with your SSH key, in one command (PowerShell 5.1 or 7).
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.5                 # steps: bundle,install
#   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.5 install
# Looks up the release's commit on GitHub itself, writes the approval line (valid 3 days, one-time nonce), signs it with
# $HOME\.ssh\id_ed25519 (or -Key <path>) using the built-in OpenSSH ssh-keygen, and prints ONE block to paste back to the operator.
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$')][string]$Version,
  [ValidatePattern('^(bundle|install|restart-nginx|restart-postgresql)(,(bundle|install|restart-nginx|restart-postgresql))*$')][string]$Steps = 'bundle,install',
  [string]$Key = (Join-Path $HOME '.ssh\id_ed25519')
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Key)) { throw "no SSH key at $Key (use -Key)" }
$repo = 'https://api.github.com/repos/agit8or1/office-unbound'
$ref = Invoke-RestMethod "$repo/git/ref/tags/v$Version"
$sha = $ref.object.sha
if ($ref.object.type -eq 'tag') { $sha = (Invoke-RestMethod "$repo/git/tags/$sha").object.sha }
if ($sha -notmatch '^[0-9a-f]{40}$') { throw "could not read the commit of v$Version" }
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
  Write-Host '----- paste everything below back to the operator -----'
  Write-Output $line
  Get-Content "$file.sig"
} finally { Remove-Item -Recurse -Force $dir }
