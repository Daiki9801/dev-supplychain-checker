[CmdletBinding()]
param()

# Interactive launcher usability regressions. Each case drives run-checker.bat
# through cmd.exe against a synthetic distribution copy under reports/. The copy
# uses CRLF line endings, which .gitattributes gives every checkout and release
# archive; cmd.exe can fail to find goto/call labels in LF-only batch files, so
# an LF copy is only run once as a logged diagnostic. Only repository-local
# synthetic folders are scanned.

$ErrorActionPreference = 'Stop'
# These assertions read English output; Japanese Windows would otherwise show Japanese.
$savedDisplayLanguage=$env:DEV_SUPPLYCHAIN_CHECKER_LANG
$env:DEV_SUPPLYCHAIN_CHECKER_LANG='en'
$repoRoot = Split-Path -Parent $PSScriptRoot
$cmd = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\cmd.exe' } else { $null }
if ([string]::IsNullOrEmpty($cmd) -or -not (Test-Path -LiteralPath $cmd -PathType Leaf)) {
    Write-Host 'Launcher usability regressions skipped: Windows cmd.exe is required.'
    exit 0
}

$script:assertions = 0
function Assert-Usability {
    param([bool]$Condition, [string]$Message)
    $script:assertions++
    if (-not $Condition) { throw $Message }
}

function Write-Utf8NoBom {
    param([string]$LiteralPath, [string]$Text)
    $parent = Split-Path -Parent $LiteralPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($LiteralPath, $Text, (New-Object Text.UTF8Encoding($false)))
}

$artifactRoot = Join-Path $repoRoot ('reports\launcher-usability-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $artifactRoot -ErrorAction Stop | Out-Null

# A target name with a space, parentheses and an ampersand exercises quoting.
$targetLeaf = 'My Project (x86) & co'
$target = Join-Path $artifactRoot ('targets\' + $targetLeaf)
Write-Utf8NoBom -LiteralPath (Join-Path $target 'sample.js') -Text 'console.log("synthetic launcher usability sample");'

function New-Distribution {
    param([string]$Name, [string]$LineEnding)
    $dist = Join-Path $artifactRoot $Name
    $launcherText = [IO.File]::ReadAllText((Join-Path $repoRoot 'run-checker.bat'))
    $launcherText = $launcherText.Replace("`r`n", "`n")
    if ($LineEnding -eq 'CRLF') { $launcherText = $launcherText.Replace("`n", "`r`n") }
    $launcherPath = Join-Path $dist 'run-checker.bat'
    Write-Utf8NoBom -LiteralPath $launcherPath -Text $launcherText
    $bytes = [IO.File]::ReadAllBytes($launcherPath)
    $hasCr = [Array]::IndexOf($bytes, [byte]13) -ge 0
    Assert-Usability -Condition ($hasCr -eq ($LineEnding -eq 'CRLF')) -Message ('Launcher copy does not use ' + $LineEnding + ' line endings.')
    foreach ($relative in @('Scan-DevSupplyChain.ps1', 'README.md', 'tests\samples\manifest.json', 'tests\samples\README.md')) {
        $destination = Join-Path $dist $relative
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $repoRoot $relative) -Destination $destination
    }
    New-Item -ItemType Directory -Path (Join-Path $dist 'iocs') -Force | Out-Null
    foreach ($ioc in Get-ChildItem -LiteralPath (Join-Path $repoRoot 'iocs') -File) {
        Copy-Item -LiteralPath $ioc.FullName -Destination (Join-Path $dist ('iocs\' + $ioc.Name))
    }
    return $dist
}

# Starts the launcher, answers each prompt in order, and returns the output,
# standard error and exit code. A step is @(textToWaitFor, inputLine); inputLine
# $null only waits. A run that has not ended TimeoutSeconds after the last step
# is stopped and returned with TimedOut set.
function Invoke-LauncherSession {
    param(
        [string]$Distribution,
        [string]$Arguments,
        [string]$WorkingDirectory,
        [object[]]$Steps = @(),
        [switch]$ExpectPauseAfterSteps,
        [int]$TimeoutSeconds = 180,
        [int]$PromptTimeoutSeconds = 120,
        [switch]$NoThrowOnMissingPrompt
    )
    # A one-step list must be written as @(,@(...)); PowerShell otherwise
    # flattens it into two strings. Reject that shape instead of sending input.
    foreach ($step in $Steps) {
        if (-not ($step -is [array]) -or $step.Count -ne 2) { throw 'Each launcher step must be a two-item array: @(textToWaitFor, inputLine).' }
    }
    $launcher = Join-Path $Distribution 'run-checker.bat'
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $cmd
    $info.Arguments = '/d /s /c ""' + $launcher + '"' + $(if ($Arguments) { ' ' + $Arguments } else { '' }) + '"'
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    $text = New-Object Text.StringBuilder
    $cursor = 0
    $missingPrompt = $null
    $timedOut = $false
    $readTask = $null
    $stepsDone = 0
    $children = @()
    try {
        [void]$process.Start()
        $errorTask = $process.StandardError.ReadToEndAsync()
        foreach ($step in $Steps) {
            $waitFor = [string]$step[0]
            while ($true) {
                $found = $text.ToString().IndexOf($waitFor, $cursor, [StringComparison]::Ordinal)
                if ($found -ge 0) { $cursor = $found + $waitFor.Length; break }
                $buffer = New-Object char[] 1
                $readTask = $process.StandardOutput.ReadAsync($buffer, 0, 1)
                if (-not $readTask.Wait($PromptTimeoutSeconds * 1000) -or $readTask.Result -ne 1) { $missingPrompt = $waitFor; break }
                [void]$text.Append($buffer[0])
            }
            if ($null -ne $missingPrompt) { break }
            if ($null -ne $step[1]) { Send-LauncherLine -Process $process -Line ([string]$step[1]) }
            $stepsDone++
        }
        # A prompt that never came leaves one read pending. Record which process
        # was running, then stop this session so that read and its output end.
        if ($null -ne $missingPrompt -and -not $process.HasExited) {
            $children = @(Get-LauncherChildren -ParentId $process.Id)
            $timedOut = $true
            foreach ($child in $children) { try { Stop-Process -Id $child.ProcessId -Force -ErrorAction Stop } catch { } }
            try { $process.Kill() } catch { }
        }
        if ($null -ne $missingPrompt -and $null -ne $readTask) {
            try { if ($readTask.Wait(10000) -and $readTask.Result -eq 1) { [void]$text.Append($buffer[0]) } } catch { }
        }
        $pausedAfterSteps = $false
        if ($ExpectPauseAfterSteps -and $null -eq $missingPrompt) {
            Start-Sleep -Seconds 3
            $pausedAfterSteps = -not $process.HasExited
            if (-not $process.HasExited) { Send-LauncherLine -Process $process -Line '' }
        }
        try { $process.StandardInput.BaseStream.Close() } catch { }
        $outputTask = $null
        if ($null -eq $readTask -or $readTask.IsCompleted) { $outputTask = $process.StandardOutput.ReadToEndAsync() }
        $waitSeconds = $TimeoutSeconds
        if ($null -ne $missingPrompt) { $waitSeconds = 10 }
        if (-not $process.WaitForExit($waitSeconds * 1000)) {
            $timedOut = $true
            try { $process.Kill() } catch { }
        }
        $process.WaitForExit()
        if ($null -ne $outputTask) { [void]$outputTask.Wait(30000) }
        [void]$errorTask.Wait(30000)
        if ($null -ne $outputTask -and $outputTask.IsCompleted) { [void]$text.Append($outputTask.Result) }
        $errorText = if ($errorTask.IsCompleted) { [string]$errorTask.Result } else { '' }
        if ($null -ne $missingPrompt -and -not $NoThrowOnMissingPrompt) {
            $childText = [string]::Join(' | ', [string[]]@($children | ForEach-Object { [string]$_.CommandLine }))
            throw ('Launcher did not print "' + $missingPrompt + '" (steps done: ' + $stepsDone + ' of ' + $Steps.Count + '; language: ' + $env:DEV_SUPPLYCHAIN_CHECKER_LANG + '; stopped: ' + $timedOut + '; child processes: ' + $childText + '). Output: ' + $text.ToString() + ' Standard error: ' + $errorText)
        }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = $text.ToString()
            ErrorText = $errorText
            PausedAfterSteps = $pausedAfterSteps
            MissingPrompt = $missingPrompt
            TimedOut = $timedOut
        }
    }
    finally {
        if (-not $process.HasExited) { try { $process.Kill() } catch { } }
        try { $process.Dispose() } catch { }
    }
}

# Child processes of one launcher started by this test, for the failure message.
function Get-LauncherChildren {
    param([int]$ParentId)
    try { return @(Get-CimInstance -ClassName Win32_Process -Filter ('ParentProcessId=' + $ParentId) -ErrorAction Stop | Select-Object ProcessId, Name, CommandLine) }
    catch { return @() }
}

# Writes one input line as a single ASCII write on the raw pipe. The
# StreamWriter is not used, so no encoding preamble is sent and the line and
# its CRLF arrive together.
function Send-LauncherLine {
    param([Diagnostics.Process]$Process, [string]$Line)
    $bytes = [Text.Encoding]::ASCII.GetBytes($Line + "`r`n")
    $Process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $Process.StandardInput.BaseStream.Flush()
}

function Get-ProjectRootLine {
    param([string]$Output)
    $lines = @($Output -split "`r?`n" | Where-Object { $_ -match '^\s*Project root:' })
    if ($lines.Count -eq 0) { return '' }
    return $lines[0].Trim()
}

function Assert-ScannedTarget {
    param([object]$Session, [string]$Label)
    Assert-Usability -Condition (-not $Session.TimedOut) -Message ($Label + ': the launcher did not finish. Output: ' + $Session.Output + ' Standard error: ' + $Session.ErrorText)
    Assert-Usability -Condition ($Session.ExitCode -in @(0, 1, 2)) -Message ($Label + ': scan exit code was ' + $Session.ExitCode + '. Output: ' + $Session.Output + ' Standard error: ' + $Session.ErrorText)
    $rootLine = Get-ProjectRootLine $Session.Output
    Assert-Usability -Condition ($rootLine.EndsWith($targetLeaf, [StringComparison]::Ordinal)) -Message ($Label + ': the scanner did not receive the target folder. Project root line: ' + $rootLine)
    Assert-Usability -Condition ($rootLine.IndexOf([char]34) -lt 0) -Message ($Label + ': a quote character reached the scanner path.')
    Assert-Usability -Condition ([bool]($Session.Output -match '(?m)^TXT:\s+\S')) -Message ($Label + ': no report path was printed.')
}

foreach ($lineEnding in @('CRLF')) {
    $dist = New-Distribution -Name ('dist-' + $lineEnding.ToLowerInvariant()) -LineEnding $lineEnding
    $label = 'launcher ' + $lineEnding

    # Quotes from "Copy as path" or drag and drop are removed from a typed path.
    $quoted = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Select mode:', '2'),
        @('Path to scan:', ('"' + $target + '"')),
        @('Traversal mode [1]:', '')
    )
    Assert-ScannedTarget -Session $quoted -Label ($label + ' quoted path')

    # Empty input at "Audit scope [1]:" uses the default folder audit.
    $auditDefault = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Select mode:', '11'),
        @('Audit scope [1]:', ''),
        @('Folder to audit:', $target)
    )
    Assert-ScannedTarget -Session $auditDefault -Label ($label + ' default audit scope')
    Assert-Usability -Condition ([bool]($auditDefault.Output -match 'HTTP2Shell:')) -Message ($label + ': the default audit scope did not run the HTTP2Shell audit.')

    # A path that does not exist is asked again; empty input cancels without a scan.
    $missing = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Select mode:', '2'),
        @('Path to scan:', (Join-Path $target 'missing-folder')),
        @('Path not found:', $null),
        @('Path to scan:', '')
    )
    Assert-Usability -Condition ($missing.ExitCode -eq 0 -and $missing.Output -match 'Cancelled\.') -Message ($label + ': missing path was not re-prompted and cancelled. Output: ' + $missing.Output)
    Assert-Usability -Condition ($missing.Output -notmatch 'Phase 1/|\[1/') -Message ($label + ': a scan started for a missing path.')

    # An unsupported traversal choice is asked again instead of closing.
    $traversal = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Select mode:', '2'),
        @('Path to scan:', $target),
        @('Traversal mode [1]:', '9'),
        @('Unsupported traversal selection', $null),
        @('Traversal mode [1]:', '1')
    )
    Assert-ScannedTarget -Session $traversal -Label ($label + ' traversal re-prompt')

    # A trailing backslash must not escape the closing quote passed to powershell.exe.
    $trailing = Invoke-LauncherSession -Distribution $dist -Arguments ('path "' + $target + '\" --no-pause') -WorkingDirectory $dist
    Assert-ScannedTarget -Session $trailing -Label ($label + ' trailing backslash')
    $reportPattern = '(?m)^TXT:\s+.*\\' + [regex]::Escape((Split-Path -Leaf $dist)) + '\\reports\\dev-supplychain-report-'
    Assert-Usability -Condition ([bool]($trailing.Output -match $reportPattern)) -Message ($label + ': the trailing-backslash run lost the arguments after -Path. Output: ' + $trailing.Output)

    # From the checker's own folder, menu 1 asks for the project folder.
    $own = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @("This is the checker's own folder.", $null),
        @('Select mode:', '1'),
        @('Project folder to scan (Enter to cancel):', $target)
    )
    Assert-ScannedTarget -Session $own -Label ($label + ' own-folder prompt')

    # From another folder, menu 1 scans that folder without asking.
    $other = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $target -Steps @(
        ,@('Select mode:', '1')
    )
    Assert-ScannedTarget -Session $other -Label ($label + ' current folder')
    Assert-Usability -Condition ($other.Output -notmatch 'Project folder to scan' -and $other.Output -notmatch "checker's own folder") -Message ($label + ': a project folder was treated as the checker folder.')

    # Without --no-pause, cancelling waits for a key so a double-clicked window stays open.
    $paused = Invoke-LauncherSession -Distribution $dist -Arguments '' -WorkingDirectory $dist -Steps @(
        @('Select mode:', '2'),
        @('Path to scan:', ''),
        @('Cancelled.', $null)
    ) -ExpectPauseAfterSteps
    Assert-Usability -Condition ($paused.PausedAfterSteps) -Message ($label + ': the launcher closed without waiting after a cancelled prompt.')
    Assert-Usability -Condition ($paused.ExitCode -eq 0) -Message ($label + ': cancelled prompt exit code was ' + $paused.ExitCode)

    # Menu 0 exits immediately; the previous 10 still works.
    foreach ($exitChoice in @('0', '10')) {
        $exitSession = Invoke-LauncherSession -Distribution $dist -Arguments '' -WorkingDirectory $dist -Steps @(
            ,@('Select mode:', $exitChoice)
        )
        Assert-Usability -Condition ($exitSession.ExitCode -eq 0 -and $exitSession.Output -notmatch 'Phase 1/|\[1/') -Message ($label + ': menu choice ' + $exitChoice + ' did not exit cleanly.')
    }
}

# --detail selects the technical display, in either order with --no-pause.
foreach ($flags in @('--no-pause --detail', '--detail --no-pause')) {
    $detail = Invoke-LauncherSession -Distribution $dist -Arguments ('path "' + $target + '" ' + $flags) -WorkingDirectory $dist
    Assert-ScannedTarget -Session $detail -Label ($label + ' ' + $flags)
    Assert-Usability -Condition ($detail.Output -match 'Phase 1/' -and $detail.Output -match '(?m)^OverallResult:') -Message ($label + ' ' + $flags + ': the technical display was not selected. Output: ' + $detail.Output)
}
$badFlag = Invoke-LauncherSession -Distribution $dist -Arguments ('path "' + $target + '" --no-pause --detail unexpected') -WorkingDirectory $dist
Assert-Usability -Condition ($badFlag.ExitCode -eq 4 -and $badFlag.Output -notmatch 'Phase 1/|\[1/') -Message ($label + ': an extra fifth argument was accepted.')

# Japanese prompts come from the scanner. The console code page of the test host
# may not hold Japanese, so the steps wait only for ASCII parts of the text.
$env:DEV_SUPPLYCHAIN_CHECKER_LANG = 'ja'
try {
    $japanese = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Ctrl+C', $null),
        @('> ', '2'),
        @('> ', $target),
        @('[1]:', $null),
        @('> ', '')
    )
    $japaneseCancel = Invoke-LauncherSession -Distribution $dist -Arguments '--no-pause' -WorkingDirectory $dist -Steps @(
        @('Ctrl+C', $null),
        @('> ', '2'),
        @('> ', (Join-Path $target 'missing-folder')),
        @('missing-folder', $null),
        @('> ', '')
    )
}
finally { $env:DEV_SUPPLYCHAIN_CHECKER_LANG = 'en' }
Assert-Usability -Condition (-not $japanese.TimedOut -and $japanese.ExitCode -in @(0, 1, 2)) -Message ($label + ': the Japanese menu did not complete a scan. Output: ' + $japanese.Output + ' Standard error: ' + $japanese.ErrorText)
Assert-Usability -Condition ($japanese.Output -match '(?m)^TXT:\s+\S' -and $japanese.Output.Contains($targetLeaf) -and $japanese.Output -notmatch 'Select mode:|Path to scan:') -Message ($label + ': the Japanese menu showed English prompts or did not scan the target. Output: ' + $japanese.Output)

Assert-Usability -Condition (-not $japaneseCancel.TimedOut -and $japaneseCancel.ExitCode -eq 0 -and $japaneseCancel.Output -notmatch 'Phase 1/|\[1/') -Message ($label + ': the Japanese prompt did not ask again for a missing path and cancel. Output: ' + $japaneseCancel.Output)

# Diagnostic only: record whether cmd.exe finds the labels of an LF-only copy.
# The release archive no longer ships one; this keeps the evidence in the log.
$lfDist = New-Distribution -Name 'dist-lf-diagnostic' -LineEnding 'LF'
$lfSession = Invoke-LauncherSession -Distribution $lfDist -Arguments '--no-pause' -WorkingDirectory $lfDist -Steps @(
    @('Select mode:', '2'),
    @('Path to scan:', '')
) -TimeoutSeconds 20 -PromptTimeoutSeconds 20 -NoThrowOnMissingPrompt
$labelMissing = [bool]($lfSession.ErrorText -match '(?i)batch label') -or [bool]($lfSession.Output -match '(?i)batch label')
Write-Host ('LF launcher diagnostic (not asserted): reachedPathPrompt={0}; labelNotFoundMessage={1}; timedOut={2}; exitCode={3}' -f ($null -eq $lfSession.MissingPrompt), $labelMissing, $lfSession.TimedOut, $lfSession.ExitCode)
if (-not [string]::IsNullOrWhiteSpace($lfSession.ErrorText)) { Write-Host ('LF launcher diagnostic standard error: ' + $lfSession.ErrorText.Trim()) }

Write-Host ('Launcher usability regressions passed: {0} assertions. Artifacts: {1}' -f $script:assertions, $artifactRoot)
$env:DEV_SUPPLYCHAIN_CHECKER_LANG=$savedDisplayLanguage
