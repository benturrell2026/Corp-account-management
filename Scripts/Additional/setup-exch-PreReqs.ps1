#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Domain
    ,[string]$DomainSuffix
    ,[string]$LogFile
)

Set-StrictMode -Version Latest

Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'Modules\CorpAdmin\CorpAdmin.psd1') -Force -DisableNameChecking
$Env = Get-EnvironmentConfig

$ServerName = "$env:computername"
$regKey = "HKLM:\software\microsoft\windows nt\currentversion"
$Core = (Get-ItemProperty $regKey).InstallationType -eq "Server Core"
$FeatureName = @(
    "Server-Media-Foundation", "NET-Framework-45-Core", "NET-Framework-45-ASPNET", "NET-WCF-HTTP-Activation45", "NET-WCF-Pipe-Activation45", "NET-WCF-TCP-Activation45", "NET-WCF-TCP-PortSharing45"
    , "RPC-over-HTTP-proxy", "RSAT-Clustering", "RSAT-Clustering-CmdInterface", "RSAT-Clustering-PowerShell", "WAS-Process-Model", "Web-Asp-Net45", "Web-Basic-Auth", "Web-Client-Auth", "Web-Digest-Auth"
    , "Web-Dir-Browsing", "Web-Dyn-Compression", "Web-Http-Errors", "Web-Http-Logging", "Web-Http-Redirect", "Web-Http-Tracing", "Web-ISAPI-Ext", "Web-ISAPI-Filter", "Web-Metabase", "Web-Mgmt-Service"
    , "Web-Net-Ext45", "Web-Request-Monitor", "Web-Server", "Web-Stat-Compression", "Web-Static-Content", "Web-Windows-Auth", "Web-WMI", "RSAT-ADDS", "RSAT-AD-PowerShell"
)
if (-not $Core) {
    $FeatureName += @("RSAT-Clustering-Mgmt", "Web-Mgmt-Console", "Windows-Identity-Foundation")
}
$FeatureToRemove = @("NET-WCF-MSMQ-Activation45", "MSMQ")
$ScriptPath = $PSScriptRoot
$ScriptTitle = "$Domain Exchange Prereq Script"
$LogPath = "$ScriptPath\LogFiles"
if (!(TEST-PATH $LogPath)) {
    Write-Host "Creating log folder"
    New-Item $LogPath -type directory -force
}
if (!$LogFile) {
    $LogFileName = $Domain + "_exchange_prereq_log-$(Get-Date -Format 'yyyyMMdd')"
    $LogIndex = 0
    while (Test-Path "$LogPath\$($LogFileName)_$LogIndex.log") {
        $LogIndex ++
    }
    $LogFile = "$LogPath\$($LogFileName)_$LogIndex.log"
}
Write-LogFile -LogFile $LogFile -LogString ("=" * 80)
Write-LogFile -LogFile $LogFile -LogString "Log file is '$LogFile'"
Write-LogFile -LogFile $LogFile -LogString "Script path is '$ScriptPath'"
Write-LogFile -LogFile $LogFile -LogString "$ScriptTitle"
Write-LogFile -LogFile $LogFile -LogString "Errors and warnings will be displayed below. See the log file '$LogFile' for further details of these"
Write-LogFile -LogFile $LogFile -LogString ("=" * 80)
Write-LogFile -LogFile $LogFile -LogString "Note - Script must be run THREE TIMES on this server - first to do the domain join, second to elevate, then finally to set up Exchange Prereqs"
Write-LogFile -LogFile $LogFile -LogString ("=" * 80)
Write-LogFile -LogFile $LogFile -LogString " "

Write-LogFile -LogFile $LogFile -LogString "Installing required Windows features..."
$InstallResult = Install-WindowsFeature -Name $FeatureName -IncludeManagementTools
if ($InstallResult.Success) {
    $InstalledList = ($InstallResult.FeatureResult | Select-Object -ExpandProperty Name) -join ', '
    if ($InstalledList) {
        Write-LogFile -LogFile $LogFile -LogString "Newly installed features: $InstalledList" -ForegroundColor Green
    } else {
        Write-LogFile -LogFile $LogFile -LogString "All required Windows features were already installed." -ForegroundColor Green
    }
} else {
    Write-LogFile -LogFile $LogFile -LogString "ERROR: Failed to install one or more Windows features." -ForegroundColor Red
    throw "Windows feature installation failed."
}
$PresentToRemove = Get-WindowsFeature -Name $FeatureToRemove | Where-Object InstallState -Eq Installed
if ($PresentToRemove) {
    Write-LogFile -LogFile $LogFile -LogString "Removing legacy features: $($PresentToRemove.Name -join ', ')"
    Remove-WindowsFeature -Name $PresentToRemove.Name | Out-Null
} else {
    Write-LogFile -LogFile $LogFile -LogString "No legacy MSMQ features present." -ForegroundColor Green
}
if ((Get-CimInstance win32_computersystem).partofdomain -eq $false) {
    If (!$DomainSuffix) {
        $DomainSuffix = READ-HOST 'Enter a public FQDN- '
    }
    $DNSSuffix = "$Domain.$DomainSuffix"
    Add-Computer -DomainName "$DNSSuffix" -Restart
} else {
    if ((Get-CimInstance win32_computersystem).partofdomain -eq $true) {
        $EndPath = (Get-ADDomain -Identity $Domain).DistinguishedName
        $DNSSuffix = (Get-ADDomain -Identity $Domain).DNSRoot
        $Location = "OU=$($Env.OUs.DomainComputers),$EndPath"
        $Member = "$env:username"
        $DCHostName = (Get-ADDomain).PDCEmulator # Use this DC for all create/update operations, otherwise aspects may fail due to replication/timing issues
        $requiredGroups = @('Domain Admins')
        if (-not (Test-IsMemberOf -Sam $env:USERNAME -GroupNames $requiredGroups -DCHostName $DCHostName)) {
            Write-LogFile -LogFile $LogFile -LogString "Invoker is not authorised to run this script. Required privileges not present. Aborting." -ForegroundColor Red
            throw "Invoker is not authorised to run this script. Required privileges not present. Aborting."
        }
        try {
            Get-ADComputer $ServerName -Server $DCHostName | Move-ADObject -TargetPath "ou=Servers,$Location" -Server $DCHostName
        } catch [Microsoft.ActiveDirectory.Management.ADException] {
            # Already moved - first run already moved it
            if ($_.Exception.Message -notmatch "already exists in target container") {
                throw
            }
        }
        $requiredGroups = @('Enterprise Admins', 'Schema Admins')
        if (-not (Test-IsMemberOf -Sam $env:USERNAME -GroupNames $requiredGroups -DCHostName $DCHostName)) {
            Add-GroupMember -LogFile $LogFile -DCHostName $DCHostName -Group "Enterprise Admins" -Member $Member -TimeSpan $Env.Security.MaxElevationMinutes
            Add-GroupMember -LogFile $LogFile -DCHostName $DCHostName -Group "Schema Admins" -Member $Member -TimeSpan $Env.Security.MaxElevationMinutes
            logoff
            exit
        }
        Write-LogFile -LogFile $LogFile -LogString "Intalling IIS URL Rewrite"
        Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"\\$DNSSuffix\Store\Software\rewrite_amd64_en-US.msi`" /qn /norestart" -Wait
        Write-LogFile -LogFile $LogFile -LogString "Intalling Visual C++ Runtime"
        Start-Process -Filepath "\\$DNSSuffix\Store\Software\vc_redist.x64.exe" -Argumentlist "/Q" -wait
        Write-LogFile -LogFile $LogFile -LogString "Launching Exchange Setup with the /PrepareAD switch"
        try {
            .\Setup.exe /IAcceptExchangeServerLicenseTerms_DiagnosticDataON /PrepareAD /OrganizationName:"$Domain"
            if ($LASTEXITCODE -ne 0) { throw "Exchange PrepareAD failed - exit code $LASTEXITCODE." }
        } finally {
            try {
                Remove-ADGroupMember -Identity "Enterprise Admins" -Members $Member -Confirm:$False -Server $DCHostName
                Write-LogFile -LogFile $LogFile -LogString "Removed $Member from Enterprise Admins"
            } catch [Microsoft.ActiveDirectory.Management.ADException] {
                # Already not a member - first run already removed it
                if ($_.Exception.Message -notmatch "not a member") {
                    throw
                }
            }
            try {
                Remove-ADGroupMember -Identity "Schema Admins" -Members $Member -Confirm:$False -Server $DCHostName
                Write-LogFile -LogFile $LogFile -LogString "Removed $Member from Schema Admins"
            } catch [Microsoft.ActiveDirectory.Management.ADException] {
                # Already not a member - first run already removed it
                if ($_.Exception.Message -notmatch "not a member") {
                    throw
                }
            }
        }
        Restart-Computer
    }
}
