<#
  Export-GPOLinks.ps1 - inventory of every GPO link (domain root + all OUs).
  GPO backups do NOT include links (gPLink lives on the OU), so keep this with every Backup-GPO.
  Run on a DC or a machine with GPMC/RSAT. Output: CSV next to the backups.
#>
param([string]$Path = "C:\GPOBackups")

$targets = @((Get-ADDomain).DistinguishedName) + (Get-ADOrganizationalUnit -Filter *).DistinguishedName
$targets | ForEach-Object {
    $t = $_
    (Get-GPInheritance -Target $t).GpoLinks |
        Select-Object @{n='Target';e={$t}}, DisplayName, GpoId, Enabled, Enforced, Order
} | Export-Csv (Join-Path $Path "gpo-links-$(Get-Date -Format yyyyMMdd).csv") -NoTypeInformation
