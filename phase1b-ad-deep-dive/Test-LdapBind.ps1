# Test-LdapBind.ps1
# Phase 1B - Tests whether a DC accepts unsigned vs signed LDAP binds.
# Expected on a hardened DC: unsigned = FAILED, signed = SUCCESS.
# Run from CLIENT01 (normal PowerShell).

Add-Type -AssemblyName System.DirectoryServices.Protocols
$dc   = 'dc01.corp.armstrongiam.com'
$cred = Get-Credential -UserName 'adm-marcus.bell@armstrongiam.com' -Message 'LDAP bind test'

function Test-Bind($label, $authType, $sign) {
    $id   = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($dc, 389)
    $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($id, $cred, $authType)
    $conn.SessionOptions.ProtocolVersion = 3
    if ($sign) { $conn.SessionOptions.Signing = $true; $conn.SessionOptions.Sealing = $true }
    try   { $conn.Bind(); Write-Host "$label : SUCCESS" -ForegroundColor Green }
    catch { Write-Host "$label : FAILED - $($_.Exception.InnerException.Message)" -ForegroundColor Red }
    finally { $conn.Dispose() }
}

Test-Bind 'Simple bind, unsigned (cleartext)' ([System.DirectoryServices.Protocols.AuthType]::Basic)     $false
Test-Bind 'Negotiate bind, signed + sealed'   ([System.DirectoryServices.Protocols.AuthType]::Negotiate) $true