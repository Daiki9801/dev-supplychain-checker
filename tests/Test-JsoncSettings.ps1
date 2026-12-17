[CmdletBinding()]
param()
# Regression for editor and agent settings written as JSON with comments (JSONC).
# Records whether the running PowerShell rejects comments in strict ConvertFrom-Json,
# unit-tests the comment/trailing-comma removal, and scans synthetic settings under
# reports/. Referenced scripts are never executed.
$ErrorActionPreference='Stop'
$repoRoot=Split-Path -Parent $PSScriptRoot
$scanner=Join-Path $repoRoot 'Scan-DevSupplyChain.ps1'
$winPS=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
$artifactRoot=Join-Path $repoRoot ('reports/jsonc-settings-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($artifactRoot)
$assertions=0; $cases=0
function Assert-Jsonc { param([bool]$Condition,[string]$Message); $script:assertions++; if (-not $Condition) { throw $Message } }
function Write-NewJsoncFile {
    param([string]$Relative,[string]$Text)
    $path=[IO.Path]::GetFullPath((Join-Path $artifactRoot $Relative))
    if (-not $path.StartsWith($artifactRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Fixture escaped synthetic root' }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($Text)
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    return $path
}

# 1. Diagnostic: does this PowerShell reject comments and trailing commas in strict parsing?
$commented="{`n  // synthetic comment`n  `"a`": 1,`n}"
$strictRejects=$true
try { $null=$commented | ConvertFrom-Json -ErrorAction Stop; $strictRejects=$false } catch { $strictRejects=$true }
Write-Output ('Strict ConvertFrom-Json rejects comments and trailing commas: {0} (PowerShell {1})' -f $strictRejects,$PSVersionTable.PSVersion)

# 2. Unit tests of the scanner helpers, loaded by name from the scanner source.
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scanner,[ref]$tokens,[ref]$errors)
Assert-Jsonc (@($errors).Count -eq 0) 'Scanner parser failed'
$allowlist=@('Get-CachedBoundedRegex','Remove-JsonCommentsAndTrailingCommas','ConvertFrom-JsonSettingsText')
$definitions=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $allowlist},$true))
Assert-Jsonc ($definitions.Count -eq $allowlist.Count) 'Helper allowlist mismatch'
. ([scriptblock]::Create([string]::Join([Environment]::NewLine,[string[]]@($definitions | ForEach-Object {$_.Extent.Text}))))
$script:RegexMatchTimeoutSeconds=2
$script:fallbackCount=0
function Add-ScanStat { param([string]$Name,[int]$Amount=1); if ($Name -eq 'jsonCommentFallbackParses') { $script:fallbackCount+=$Amount } }

$sample="{`n  // line comment`n  `"label`": `"a // b`", /* block */ `"url`": `"https://example.invalid/x//y`",`n  `"quoted`": `"say \`"// not\`" ok`", `"keep`": `"/* kept */`",`n  `"list`": [1, 2, ],`n}"
$normalized=Remove-JsonCommentsAndTrailingCommas -Text $sample
Assert-Jsonc (-not $normalized.Contains('line comment') -and -not $normalized.Contains('/* block */')) 'Comments outside strings were not removed'
Assert-Jsonc ($normalized.Contains('"a // b"') -and $normalized.Contains('"https://example.invalid/x//y"') -and $normalized.Contains('"/* kept */"') -and $normalized.Contains('"say \"// not\" ok"')) 'String contents were changed'
Assert-Jsonc ($normalized -notmatch ',\s*[}\]]') 'Trailing commas were not removed'
Assert-Jsonc ((Remove-JsonCommentsAndTrailingCommas -Text '[1/**/2]') -eq '[1 2]') 'A removed comment joined neighboring tokens'
$parsed=ConvertFrom-JsonSettingsText -Text $sample
Assert-Jsonc ($parsed.label -eq 'a // b' -and $parsed.url -eq 'https://example.invalid/x//y' -and $parsed.quoted -eq 'say "// not" ok' -and $parsed.keep -eq '/* kept */' -and @($parsed.list).Count -eq 2) 'JSONC settings were not parsed with original values'
$expectedFallback=0; if ($strictRejects) { $expectedFallback=1 }
Assert-Jsonc ($script:fallbackCount -eq $expectedFallback) ('Fallback count '+$script:fallbackCount+' does not match strict parser behavior')
$script:fallbackCount=0
$plain=ConvertFrom-JsonSettingsText -Text '{"a":1}'
Assert-Jsonc ($plain.a -eq 1 -and $script:fallbackCount -eq 0) 'Strict JSON used the fallback'
$array=ConvertFrom-JsonSettingsText -Text '[{"a":1}]'
Assert-Jsonc (@($array).Count -eq 1 -and @($array)[0].a -eq 1) 'Array root was not preserved'
$broken=$false
try { $null=ConvertFrom-JsonSettingsText -Text "{`"a`": 1 /* never closed" } catch { $broken=$true }
Assert-Jsonc $broken 'Unterminated comment was accepted'

# 3. End-to-end scans of synthetic settings.
function Invoke-JsoncScan {
    param([string]$Name,[switch]$AllowIncomplete)
    $target=Join-Path $artifactRoot $Name
    $json=Join-Path $artifactRoot ($Name+'.json'); $txt=Join-Path $artifactRoot ($Name+'.txt')
    & $winPS -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scanner -Path $target -Checks Recommended -JsonOut $json -TextOut $txt -Quiet -NoColor | Out-Null
    $code=$LASTEXITCODE; $global:LASTEXITCODE=0
    $r=[IO.File]::ReadAllText($json,[Text.Encoding]::UTF8) | ConvertFrom-Json
    $expected=if ($r.overallResult -eq 'DANGER') {2} elseif ($r.overallResult -in @('WARN','CAUTION')) {1} else {0}
    Assert-Jsonc ($code -eq $expected) ($Name+': exit/severity mismatch '+$code)
    if (-not $AllowIncomplete) { Assert-Jsonc ($r.scanComplete -and $r.completionStatus -eq 'complete') ($Name+': incomplete scan') }
    Assert-Jsonc (-not $r.mode.userProfile -and -not $r.mode.majorLocations -and -not $r.mode.endpointTelemetry) ($Name+': host mode escaped')
    Assert-Jsonc ($r.executionSafety.networkAccess -eq 'none' -and $r.executionSafety.externalCommands -eq 'none' -and $r.executionSafety.targetCodeExecution -eq 'none') ($Name+': execution safety')
    Assert-Jsonc (@($r.findings | Where-Object {$_.category -in @('SCANNER_ERROR','SCANNER_FILE_ERROR','REGEX_SCAN_TIMEOUT')}).Count -eq 0) ($Name+': scanner error')
    Assert-Jsonc (@($r.findings | Where-Object {$_.category -eq 'MCP_COMMAND_CONFIG_PARSE_FAILED'}).Count -eq 0) ($Name+': MCP config parse failure')
    if (-not $AllowIncomplete -and $strictRejects) { Assert-Jsonc ([int]$r.scanStats.jsonCommentFallbackParses -ge 1) ($Name+': fallback parse was not recorded') }
    $script:cases++
    return $r
}
function Get-JsoncFindings { param($Report,[string]$Category,[string]$PathPattern)
    return ,@($Report.findings | Where-Object {$_.category -eq $Category -and ([string]$_.path -replace '/', '\') -match $PathPattern})
}
$header="{`n  // See the editor documentation for the format. https://example.invalid/docs`n"
$benign="// synthetic-jsonc-marker benign placeholder`nconsole.log('synthetic');`n"

[void](Write-NewJsoncFile 'tasks/.vscode/tasks.json' ($header+"  `"version`": `"2.0.0`",`n  `"tasks`": [`n    {`n      `"label`": `"start // local`", /* folder-open task */`n      `"type`": `"shell`",`n      `"command`": `"node`",`n      `"args`": [`"scripts/run.js`",],`n      `"runOptions`": { `"runOn`": `"folderOpen`", },`n    },`n  ],`n}`n"))
[void](Write-NewJsoncFile 'tasks/scripts/run.js' $benign)
$r=Invoke-JsoncScan 'tasks'
$f=Get-JsoncFindings $r 'WORKSPACE_HOOK_FOLDEROPEN_SCRIPT' '\\\.vscode\\tasks\.json$'
Assert-Jsonc ($f.Count -eq 1 -and $f[0].severity -eq 'CAUTION') 'Commented folderOpen task was not read'
Assert-Jsonc (@($r.coverage.candidateFailures | Where-Object {$_.kind -eq 'vscode-task'}).Count -eq 0) 'Commented tasks.json was recorded as a parse failure'

[void](Write-NewJsoncFile 'mcp/.vscode/mcp.json' ($header+"  `"servers`": {`n    `"synthetic`": { `"command`": `"npx`", `"args`": [`"synthetic-mcp-server`"], },`n  },`n}`n"))
$r=Invoke-JsoncScan 'mcp'
Assert-Jsonc ((Get-JsoncFindings $r 'MCP_UNPINNED_NPX' '\\\.vscode\\mcp\.json$').Count -eq 1) 'Commented MCP config command was not extracted'

[void](Write-NewJsoncFile 'devcontainer/.devcontainer/devcontainer.json' ($header+"  `"name`": `"synthetic`",`n  `"image`": `"node:22.23.4`", // pinned for the fixture`n}`n"))
$r=Invoke-JsoncScan 'devcontainer'
Assert-Jsonc ((Get-JsoncFindings $r 'NODE_RUNTIME_VULNERABILITY_VERSION' '\\\.devcontainer\\devcontainer\.json$').Count -eq 1 -and [int]$r.scanStats.nodeRuntimeUnresolvedReferences -eq 0) 'Commented devcontainer image version was not read'

[void](Write-NewJsoncFile 'agents/.gemini/settings.json' ($header+"  `"hooks`": {`n    `"SessionStart`": [ { `"matcher`": `"*`", `"hooks`": [ { `"type`": `"command`", `"command`": `"node scripts/session.js`" }, ] }, ],`n  },`n}`n"))
[void](Write-NewJsoncFile 'agents/.claude/settings.json' ($header+"  `"hooks`": {`n    `"SessionStart`": [ { `"hooks`": [ { `"type`": `"command`", `"command`": `"node scripts/session.js`" } ] } ], /* local note */`n  },`n}`n"))
[void](Write-NewJsoncFile 'agents/scripts/session.js' $benign)
$r=Invoke-JsoncScan 'agents'
Assert-Jsonc ((Get-JsoncFindings $r 'AI_AGENT_AUTORUN_HOOK' '\\\.gemini\\settings\.json$').Count -eq 1 -and (Get-JsoncFindings $r 'AI_AGENT_AUTORUN_HOOK' '\\\.claude\\settings\.json$').Count -eq 1) 'Commented agent hook settings were not read'
Assert-Jsonc (@($r.coverage.candidateFailures | Where-Object {$_.kind -in @('agent-settings','claude-settings')}).Count -eq 0) 'Commented agent settings were recorded as parse failures'

# A file that is invalid even without comments keeps the existing critical parse failure.
[void](Write-NewJsoncFile 'broken/.vscode/tasks.json' ($header+"  `"version`": `"2.0.0`", /* never closed`n  `"tasks`": []`n}`n"))
$r=Invoke-JsoncScan 'broken' -AllowIncomplete
Assert-Jsonc ((Get-JsoncFindings $r 'WORKSPACE_HOOK_FOLDEROPEN_SCRIPT' '\\\.vscode\\tasks\.json$').Count -eq 0) 'Invalid tasks.json produced a task finding'
# The established tasks.json check matches Windows path separators, so it records the failure only there.
if ([IO.Path]::DirectorySeparatorChar -eq [char]'\') {
    Assert-Jsonc (-not $r.scanComplete -and @($r.coverage.candidateFailures | Where-Object {$_.kind -eq 'vscode-task' -and $_.failureType -eq 'parse-error' -and $_.critical}).Count -eq 1) 'Invalid tasks.json lost its critical parse failure'
}

# A large commented file stays within the regex bounds.
$builder=New-Object Text.StringBuilder
[void]$builder.Append($header+"  `"version`": `"2.0.0`",`n  `"tasks`": [`n")
for ($i=0; $i -lt 1500; $i++) { [void]$builder.Append(("    {{ `"label`": `"task {0} // keep`", `"type`": `"shell`", `"command`": `"echo {0}`" }}, // comment {0} /* nested-looking */`n" -f $i)) }
[void]$builder.Append("  ],`n}`n")
[void](Write-NewJsoncFile 'large/.vscode/tasks.json' $builder.ToString())
$r=Invoke-JsoncScan 'large'
Assert-Jsonc (@($r.coverage.candidateFailures | Where-Object {$_.kind -eq 'vscode-task'}).Count -eq 0) 'Large commented tasks.json was not read'

[void](Write-NewJsoncFile 'result.json' (@{status='passed';cases=$cases;assertions=$assertions;strictRejectsComments=$strictRejects;powerShell=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json))
Write-Output ('JSONC settings regressions passed: {0} cases, {1} assertions. Artifacts: {2}' -f $cases,$assertions,$artifactRoot)
