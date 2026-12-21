<#
.SYNOPSIS
    Checks whether groups matching a name get "Log on as a batch job" (SeBatchLogonRight)
    on THIS server, directly or through hidden paths.

.DESCRIPTION
    For every AD group (in this server's domain) whose name contains $name, it reports
    whether the right comes:
      - directly (the group is listed in the policy)
      - through an old SID from a domain migration (sIDHistory)
      - through nesting in another AD group (any depth)
      - through membership of a local group on this server that holds the right

    Read-only. Run elevated (SYSTEM or local admin) on the server you want to check.
    Compatible with Windows PowerShell 5.1.
#>

$name = 'GroupA'   # part of the group name

function Esc([string]$s) {
    # Escape a value for use inside an LDAP filter
    $s.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
}

function Get-SidString($bytes) {
    (New-Object Security.Principal.SecurityIdentifier ([byte[]]$bytes), 0).Value
}

# 1. Find matching groups first; stop if there are none
$search = [adsisearcher]"(&(objectClass=group)(|(sAMAccountName=*$(Esc $name)*)(cn=*$(Esc $name)*)))"
$found  = $search.FindAll()

if ($found.Count -eq 0) {
    "No group matching '$name' found in this server's domain."
    return
}

# 2. Get the holders of "Log on as a batch job" on this server
$tmp = Join-Path $env:TEMP ("ur_{0}.inf" -f [guid]::NewGuid())
secedit /export /areas USER_RIGHTS /cfg $tmp /quiet | Out-Null
$line = $null
if (Test-Path -LiteralPath $tmp) {
    $line = (Select-String -LiteralPath $tmp -Pattern '^SeBatchLogonRight').Line
}
Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue

if (-not $line) {
    'WARNING: could not read SeBatchLogonRight - not elevated, the export failed, or nobody holds the right.'
    return
}
"Batch logon holders: $line"
''

$holders = @(($line -split '=', 2)[1] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') })

# Local groups on this server that hold the right (checked once, reused per group)
$localHolders = @()
try {
    foreach ($lg in Get-LocalGroup) {
        if ($holders -notcontains $lg.SID.Value) { continue }
        try {
            $members = @(Get-LocalGroupMember -Group $lg -ErrorAction Stop | ForEach-Object { $_.SID.Value })
            $localHolders += [pscustomobject]@{ Name = $lg.Name; Members = $members }
        }
        catch { "  (could not read members of local group $($lg.Name))" }
    }
}
catch { "  (could not list local groups: $($_.Exception.Message))" }

# 3. Test each group
foreach ($g in $found) {
    $sid     = Get-SidString $g.Properties['objectsid'][0]
    $account = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value
    $dn      = [string]$g.Properties['distinguishedname'][0]
    $paths   = @()

    # a) Direct
    if ($holders -contains $sid -or $holders -contains $account) { $paths += 'directly' }

    # b) Old SIDs from a domain migration (sIDHistory)
    foreach ($h in $g.Properties['sidhistory']) {
        $old = Get-SidString $h
        if ($holders -contains $old) { $paths += "old SID $old (sIDHistory)" }
    }

    # c) AD groups that contain this group, at any depth
    $parents = @{}
    try {
        $ps = [adsisearcher]"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=$(Esc $dn)))"
        foreach ($p in $ps.FindAll()) {
            $psid = Get-SidString $p.Properties['objectsid'][0]
            $parents[$psid] = [string]$p.Properties['samaccountname'][0]
            if ($holders -contains $psid) { $paths += "nested in AD group $($parents[$psid])" }
        }
    }
    catch { "  (could not list parent groups of ${account}: $($_.Exception.Message))" }

    # d) Local groups on this server that hold the right and contain it (or one of its parents)
    $look = @($sid) + @($parents.Keys)
    foreach ($lh in $localHolders) {
        if (@($look | Where-Object { $lh.Members -contains $_ }).Count -gt 0) {
            $paths += "member of local group $($lh.Name)"
        }
    }

    if ($paths.Count -gt 0) { "$account ($sid) -> GETS SeBatchLogonRight via: $($paths -join '; ')" }
    else                    { "$account ($sid) -> no (not direct, not nested, no old-SID match)" }
}
