# Stores the agent account's secrets for vaultwarden-agent on this machine, encrypted with DPAPI
# for the current Windows user (%USERPROFILE%\.vaultwarden-agent\credentials.dpapi).
#   scripts\save-credentials.ps1 -ServerUrl https://vault.example.com
# client_id and client_secret are the agent account's personal API key (web vault: Settings >
# Security > Keys > View API key).
# Run again to rotate the API key or master password; it overwrites the file.
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl
)
$ErrorActionPreference = 'Stop'

function Read-Secret([string]$prompt) {
  $s = Read-Host -AsSecureString $prompt
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

$clientId = Read-Host 'client_id (user.xxxxxxxx-...)'
$clientSecret = Read-Secret 'client_secret'
$masterPassword = Read-Secret 'master password'
if (-not $clientId.StartsWith('user.') -or -not $clientSecret -or -not $masterPassword) { throw 'All three values are required; client_id starts with "user."' }

$dir = Join-Path $env:USERPROFILE '.vaultwarden-agent'
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null

$json = [ordered]@{ serverUrl = $ServerUrl; clientId = $clientId; clientSecret = $clientSecret; masterPassword = $masterPassword } | ConvertTo-Json -Compress
Add-Type -AssemblyName System.Security
$enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), [Text.Encoding]::UTF8.GetBytes('vaultwarden-agent'), 'CurrentUser')
[IO.File]::WriteAllText((Join-Path $dir 'credentials.dpapi'), [Convert]::ToBase64String($enc))

# bw keeps the old login in its data dir; drop it so the next start logs in with the new key.
$bwData = Join-Path $dir 'bw-data'
if (Test-Path $bwData) { Remove-Item -Recurse -Force $bwData }
"Saved to $dir\credentials.dpapi"
