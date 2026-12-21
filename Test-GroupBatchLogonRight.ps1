$name = 'GroupA'   # part of the group name

# 1. Find matching groups first; stop if there are none
$search = [adsisearcher]"(&(objectClass=group)(|(sAMAccountName=*$name*)(cn=*$name*)))"
$found  = $search.FindAll()

if ($found.Count -eq 0) {
    "No group matching '$name' found in this server's domain."
    return
}

# 2. Get the holders of "Log on as a batch job" on this server
$tmp = Join-Path $env:TEMP ("ur_{0}.inf" -f [guid]::NewGuid())
secedit /export /areas USER_RIGHTS /cfg $tmp /quiet | Out-Null
$line = (Select-String -LiteralPath $tmp -Pattern '^SeBatchLogonRight').Line
Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue

$holders = @(($line -split '=', 2)[1] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') })

# 3. Test each group
foreach ($g in $found) {
    $sid     = New-Object Security.Principal.SecurityIdentifier ([byte[]]$g.Properties['objectsid'][0]), 0
    $account = $sid.Translate([Security.Principal.NTAccount]).Value

    if ($holders -contains $sid.Value -or $holders -contains $account) {
        "$account ($($sid.Value)) -> HAS SeBatchLogonRight"
    } else {
        "$account ($($sid.Value)) -> no"
    }
}
