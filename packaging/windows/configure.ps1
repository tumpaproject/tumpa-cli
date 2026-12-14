# Embedded in the installer and uninstaller. Only edit the current user's settings.
param(
    [ValidateSet('Check', 'Configure', 'Remove')] [string]$Mode,
    [int]$AddPath = 0,
    [int]$StartAgent = 0
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Tumpa'
$exe = Join-Path $dir 'tcli.exe'

if ($Mode -eq 'Check') {
    foreach ($name in 'tcli.exe','tclig.exe','tumpa-pinentry.exe','tumpa-wsl','windows.md','LICENSE','uninstall.exe') {
        $file = Join-Path $dir $name
        if (Test-Path -LiteralPath $file) {
            try {
                $stream = [IO.File]::Open($file, 'Open', 'ReadWrite', 'None')
            } catch [IO.IOException] {
                # Let the wizard offer Retry for a Windows sharing violation.
                if (($_.Exception.HResult -band 0xffff) -ne 32) { throw }
                Write-Output "File in use: $file"
                exit 32
            }
            $stream.Dispose()
        }
    }
    exit 0
}

$state = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Tumpa\CLI')
if ($StartAgent -or $state.GetValue('TaskOwned', 0)) {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent()
    $name = 'Tumpa CLI Agent ' + $user.User.Value
    $task = Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq $name
    if ($task) {
        $owned = $state.GetValue('TaskOwned', 0) -and $task.Actions.Count -eq 1 -and
            $task.Actions[0].Execute -eq $exe -and $task.Actions[0].Arguments -eq 'agent --ssh'
        if ($owned -and !$StartAgent) {
            Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
        } elseif (!$owned -and $StartAgent) {
            throw "An existing scheduled task already uses the name $name"
        }
    } elseif ($StartAgent) {
        $action = New-ScheduledTaskAction -Execute $exe -Argument 'agent --ssh'
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
        $principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
    }
    $state.SetValue('TaskOwned', $StartAgent)
}

# Preserve raw %VARIABLES%, registry value type and long PATHs across upgrades.
$environment = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$path = $environment.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
$kind = if ($null -eq $path) { 'ExpandString' } else { $environment.GetValueKind('Path') }
$entries = [Collections.Generic.List[string]]::new()
if ($path) { $entries.AddRange([string[]]($path -split ';')) }
$present = $entries | Where-Object {
    [Environment]::ExpandEnvironmentVariables($_.Trim('"')).TrimEnd('\') -eq $dir
}
$changed = $false
if ($AddPath -and !$present) {
    $entries.Add($dir)
    $state.SetValue('PathOwned', 1)
    $changed = $true
} elseif (!$AddPath -and $state.GetValue('PathOwned', 0)) {
    $changed = $entries.Remove($dir)
    $state.SetValue('PathOwned', 0)
}
if ($changed) {
    if ($entries.Count) {
        $environment.SetValue('Path', ($entries -join ';'), $kind)
    } else {
        $environment.DeleteValue('Path', $false)
    }
}
