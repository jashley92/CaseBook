# Kerberos SPN helpers shared by Upgrade-CaseBook.ps1 and Verify-Install.ps1.
#
# The browser signs in to CaseBook with Negotiate: Kerberos when it can get a ticket for HTTP/<host name>, else NTLM. The
# ticket is encrypted for the account that SPN is registered on, and only the account IIS decrypts with can read it.
#   - No SPN: Windows falls back to NTLM without saying so. Sign-in works, but NTLM is slower, can't be delegated, and
#     fails where a domain turns it off.
#   - The SPN on another account: the browser gets a ticket the server can't decrypt, and sign-in can fail outright
#     (prompts, 401) rather than fall back.
#   - The SPN on two accounts: the domain controller won't issue a ticket for it, so it's NTLM again.
# Which account decrypts: the server's computer account with IIS's defaults (kernel-mode authentication on,
# useAppPoolCredentials off), else the app pool's account (useAppPoolCredentials on, or kernel mode off). A pool that
# runs as ApplicationPoolIdentity, NetworkService or LocalSystem is the computer account on the network either way.
#
# Nothing here changes anything: an SPN is set by a domain admin (setspn -S), so the scripts only say which command.
if (-not (Get-Command ConvertFrom-CaseBookIisValue -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'CaseBookIis.ps1') }

function Get-CaseBookBindingHostNames([string[]] $BindingInformation) {
    # The host names a site's http/https bindings answer to ('*:443:casebook.contoso.com' -> 'casebook.contoso.com'),
    # once each, lower-cased. A binding with no host name, an IP address or a wildcard has no name of its own for an SPN.
    $names = foreach ($b in $BindingInformation) {
        if ("$b" -notmatch ':\d*:(?<h>[^:]+)$') { continue }
        $h = $Matches['h'].Trim().ToLowerInvariant()
        $ip = $null
        if (-not $h -or $h.Contains('*') -or [Net.IPAddress]::TryParse($h.Trim('[', ']'), [ref]$ip)) { continue }
        $h
    }
    return @($names | Select-Object -Unique)
}

function Get-CaseBookTicketAccount {
    # Which account decrypts the site's Kerberos tickets, as sAMAccountName (WEB01$, svc-casebook$) and as DOMAIN\name
    # for setspn, with why. -UseKernelMode and -UseAppPoolCredentials are IIS's windowsAuthentication settings ('true',
    # 'false' or $null when unread: IIS's defaults, true and false, are assumed). -PoolUser is the pool's user name when
    # it runs as a specific account.
    param(
        [string] $UseKernelMode, [string] $UseAppPoolCredentials, [string] $PoolIdentityType, [string] $PoolUser,
        [string] $ComputerName = $env:COMPUTERNAME, [string] $ComputerDomain = $env:USERDOMAIN
    )
    $kernel = $UseKernelMode -ne 'false'
    $poolCreds = $UseAppPoolCredentials -eq 'true'
    $poolDecrypts = (-not $kernel) -or $poolCreds
    $computer = [pscustomobject]@{
        Sam = "$ComputerName`$"; Account = $(if ($ComputerDomain) { "$ComputerDomain\$ComputerName`$" } else { "$ComputerName`$" })
        Why = "this server's computer account, as IIS's defaults have it: kernel-mode authentication on, useAppPoolCredentials off"
    }
    if (-not $poolDecrypts) { return $computer }
    if ($PoolIdentityType -ne 'SpecificUser' -or -not $PoolUser) {
        # A built-in identity is the computer account on the network.
        $computer.Why = "this server's computer account, which the app pool's $(if ($PoolIdentityType) { $PoolIdentityType } else { 'built-in' }) identity is on the network"
        return $computer
    }
    $sam = ($PoolUser -split '\\')[-1]
    $why = if ($poolCreds) { 'the app pool''s account, since useAppPoolCredentials is on' } else { 'the app pool''s account, since kernel-mode authentication is off' }
    return [pscustomobject]@{ Sam = $sam; Account = $PoolUser; Why = $why }
}

function Get-CaseBookSpnVerdict {
    # What an SPN's owners mean for Kerberos sign-in: State 'ok', 'missing', 'elsewhere', 'duplicate' or 'unknown'
    # (the directory couldn't be asked), with Message and, unless ok, Fix (the setspn command, or what to look at).
    # -Owners are the sAMAccountNames the directory lists for HTTP/<HostName>.
    param([string] $HostName, $Expected, [string[]] $Owners = @(), [string] $LookupError)
    $spn = "HTTP/$HostName"
    $owners = @($Owners | Where-Object { $_ })
    if ($LookupError) {
        return [pscustomobject]@{ State = 'unknown'; Spn = $spn
            Message = "Couldn't ask the directory for $spn ($LookupError)."
            Fix = "Check it with: setspn -Q $spn. It belongs on $($Expected.Account), $($Expected.Why)." }
    }
    $add = "setspn -S $spn $($Expected.Account)"
    if ($owners.Count -eq 0) {
        return [pscustomobject]@{ State = 'missing'; Spn = $spn
            Message = "No $spn SPN: browsers sign in with NTLM, not Kerberos."
            Fix = "A domain admin runs: $add ($($Expected.Why))." }
    }
    $mine = @($owners | Where-Object { $_ -ieq $Expected.Sam })
    if ($owners.Count -gt 1) {
        $others = @($owners | Where-Object { $_ -ine $Expected.Sam })
        return [pscustomobject]@{ State = 'duplicate'; Spn = $spn
            Message = "$spn is registered on $($owners.Count) accounts ($($owners -join ', ')): the domain issues no ticket for it, so browsers use NTLM."
            Fix = "Keep it only on $($Expected.Account), $($Expected.Why): " +
                  (($others | ForEach-Object { "setspn -D $spn $_" }) -join '; ') + $(if ($mine.Count -eq 0) { "; $add" } else { '' }) + '.' }
    }
    if ($mine.Count -eq 1) {
        return [pscustomobject]@{ State = 'ok'; Spn = $spn; Message = "$spn is on $($Expected.Account): browsers can sign in with Kerberos."; Fix = $null }
    }
    return [pscustomobject]@{ State = 'elsewhere'; Spn = $spn
        Message = "$spn is on $($owners[0]), but $($Expected.Account) decrypts the tickets ($($Expected.Why)): Kerberos sign-in can fail with prompts or 401s."
        Fix = "Move it: setspn -D $spn $($owners[0]); $add. Or, if $($owners[0]) is meant to decrypt, run the app pool as it with useAppPoolCredentials on." }
}

function Find-CaseBookSpnOwners([string] $Spn) {
    # The sAMAccountNames the domain lists for an SPN, through LDAP as the user running the script (no RSAT needed).
    # Throws when the directory can't be asked: no domain, or no domain controller answering.
    $searcher = New-Object System.DirectoryServices.DirectorySearcher
    $escaped = $Spn -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29'
    $searcher.Filter = "(servicePrincipalName=$escaped)"
    [void]$searcher.PropertiesToLoad.Add('sAMAccountName')
    $searcher.ClientTimeout = [TimeSpan]::FromSeconds(15)
    try {
        return @($searcher.FindAll() | ForEach-Object { [string]$_.Properties['samaccountname'][0] })
    } finally { $searcher.Dispose() }
}

function Test-CaseBookKerberosSpns {
    # For each host name the site's bindings answer to: whether HTTP/<host> is on the account that decrypts its tickets.
    # Returns one Get-CaseBookSpnVerdict per host name (none when the bindings name no host), each with HostName and the
    # Expected account. Needs WebAdministration loaded.
    param([Parameter(Mandatory = $true)] [string] $SiteName, [string] $AppPoolName)
    $bindings = @(Get-WebBinding -Name $SiteName -ErrorAction SilentlyContinue | Where-Object { $_.protocol -in 'http', 'https' } |
        ForEach-Object { [string]$_.bindingInformation })
    $hostNames = @(Get-CaseBookBindingHostNames $bindings)
    if ($hostNames.Count -eq 0) { return @() }

    $filter = 'system.webServer/security/authentication/windowsAuthentication'
    $read = { param($name) try { "$(ConvertFrom-CaseBookIisValue (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $SiteName -Filter $filter -Name $name -ErrorAction Stop))".ToLowerInvariant() } catch { $null } }
    $type = $null; $user = $null
    if ($AppPoolName -and (Test-Path "IIS:\AppPools\$AppPoolName")) {
        $type = ConvertFrom-CaseBookIisValue (Get-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.identityType)
        $user = ConvertFrom-CaseBookIisValue (Get-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.userName)
    }
    $expected = Get-CaseBookTicketAccount -UseKernelMode (& $read 'useKernelMode') -UseAppPoolCredentials (& $read 'useAppPoolCredentials') `
        -PoolIdentityType $type -PoolUser $user
    foreach ($h in $hostNames) {
        $owners = @(); $lookupError = $null
        try { $owners = @(Find-CaseBookSpnOwners "HTTP/$h") } catch { $lookupError = $_.Exception.Message.Trim() }
        $v = Get-CaseBookSpnVerdict -HostName $h -Expected $expected -Owners $owners -LookupError $lookupError
        $v | Add-Member -NotePropertyName HostName -NotePropertyValue $h
        $v | Add-Member -NotePropertyName Expected -NotePropertyValue $expected
        $v
    }
}
