# Exercise the compiled helper over its real stdin/stdout pipes.
param([string]$BinDir = "$PSScriptRoot/../target/debug")
$ErrorActionPreference = 'Stop'
Add-Type -Namespace TumpaTest -Name Edit -MemberDefinition @'
private delegate bool Callback(IntPtr window, IntPtr param);
[System.Runtime.InteropServices.DllImport("user32.dll")]
private static extern bool EnumChildWindows(IntPtr parent, Callback visit, IntPtr param);
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
private static extern int GetClassNameW(IntPtr hwnd, System.Text.StringBuilder text, int limit);
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern IntPtr SendMessageW(IntPtr hwnd, uint message, IntPtr param, string text);
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
private static extern IntPtr SendMessageW(IntPtr hwnd, uint message, IntPtr param, System.Text.StringBuilder text);
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wparam, IntPtr lparam);
public static IntPtr FindControl(IntPtr parent, string type, string caption) {
    IntPtr result = IntPtr.Zero;
    EnumChildWindows(parent, delegate(IntPtr hwnd, IntPtr unused) {
        var buffer = new System.Text.StringBuilder(256);
        GetClassNameW(hwnd, buffer, buffer.Capacity);
        if (buffer.ToString().IndexOf("." + type + ".", StringComparison.OrdinalIgnoreCase) < 0)
            return true;
        if (caption != null) {
            buffer.Length = 0;
            SendMessageW(hwnd, 13, (IntPtr)buffer.Capacity, buffer);
            if (buffer.ToString() != caption) return true;
        }
        result = hwnd;
        return false;
    }, IntPtr.Zero);
    return result;
}
'@

$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = (Resolve-Path "$BinDir/tumpa-pinentry.exe").Path
$start.UseShellExecute = $false
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$proc = [Diagnostics.Process]::Start($start)

function Read-Reply {
    $read = $proc.StandardOutput.ReadLineAsync()
    if (!$read.Wait(10000)) { throw 'Timed out waiting for pinentry' }
    return $read.Result
}
function Assert-Reply([string]$Command, [string]$Expected) {
    $reply = Read-Reply
    if ($reply -cne $Expected) {
        # Report the frame type or error code only. Data frames may contain a PIN.
        $kind = if ($null -eq $reply) { 'EOF' }
                elseif ($reply -cmatch '^(ERR [0-9]+|OK|D|S)(?: |$)') { $Matches[1] }
                else { 'unknown frame' }
        throw "Unexpected pinentry response to $Command (received $kind, expected '$Expected')"
    }
}
function Answer-Dialog([string]$Action, [string]$InputText) {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $proc.Refresh()
        if ($proc.HasExited) { throw 'Pinentry exited before showing a dialog' }
        $hwnd = $proc.MainWindowHandle
        if ($hwnd -ne [IntPtr]::Zero -and $proc.MainWindowTitle -eq 'Tumpa') {
            $edit = [TumpaTest.Edit]::FindControl($hwnd, 'EDIT', [NullString]::Value)
            $button = [TumpaTest.Edit]::FindControl($hwnd, 'BUTTON', $Action)
            if ($edit -ne [IntPtr]::Zero -and $button -ne [IntPtr]::Zero) { break }
        }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$edit -or !$button -or $edit -eq [IntPtr]::Zero -or $button -eq [IntPtr]::Zero) {
        throw "Missing $Action dialog controls (window title '$($proc.MainWindowTitle)')"
    }
    if ([TumpaTest.Edit]::SendMessageW($edit, 0x00D2, [IntPtr]::Zero, $null) -eq [IntPtr]::Zero) {
        throw 'Password masking disabled'
    }
    if ($Action -eq 'OK') {
        # WM_SETTEXT goes only to this child process's masked edit control.
        $result = [TumpaTest.Edit]::SendMessageW($edit, 0x000C, [IntPtr]::Zero, $InputText)
        if ($result -eq [IntPtr]::Zero) { throw 'Could not fill test PIN' }
    }
    if (![TumpaTest.Edit]::PostMessageW($button, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)) {
        throw 'Could not click test button'
    }
}

try {
    Assert-Reply 'startup' 'OK Tumpa pinentry ready'
    foreach ($line in 'SETKEYINFO test', 'SETDESC Test%0AWindows', 'SETPROMPT Test PIN') {
        $proc.StandardInput.WriteLine($line)
        Assert-Reply ($line.Split(' ')[0]) 'OK'
    }
    if ([Environment]::UserInteractive) {
        # Exercise multi-frame UTF-8 data, literal percent, and trailing spaces.
        $sample = '  %' + ([string][char]0x00E9) * 400 + '  '
        $proc.StandardInput.WriteLine('GETPIN')
        Answer-Dialog 'OK' $sample
        $encoded = ''
        while (($reply = Read-Reply) -clike 'D *') {
            if ($reply.Length -ge 1000) { throw 'Oversized data frame' }
            $encoded += $reply.Substring(2)
        }
        if ($reply -cne 'OK' -or [Uri]::UnescapeDataString($encoded) -cne $sample) {
            throw 'Test passphrase did not round-trip'
        }
        $proc.StandardInput.WriteLine('GETPIN')
        Answer-Dialog 'Cancel' ''
        Assert-Reply 'GETPIN (cancel)' 'ERR 83886179 Operation cancelled'
    } else {
        $proc.StandardInput.WriteLine('GETPIN')
        Assert-Reply 'GETPIN (headless)' 'ERR 1 Interactive desktop unavailable'
        Write-Output 'Verified headless response. GUI submission and cancellation require a desktop.'
    }
    $proc.StandardInput.WriteLine('BYE')
    Assert-Reply 'BYE' 'OK'
    if (!$proc.WaitForExit(5000) -or $proc.ExitCode -ne 0) { throw 'Pinentry did not exit cleanly' }
} finally {
    if (!$proc.HasExited) { $proc.Kill() }
    $proc.Dispose()
}
