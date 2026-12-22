[CmdletBinding()]
param()
# Regression for the December 16, 2026 IOC review additions. Every fixture is
# synthetic and created under reports/. Real artifact hashes are never needed:
# hash selectors are exercised through a new synthetic distribution whose copied
# known-files.json substitutes the hashes of benign synthetic files. Reported
# marker strings are assembled at run time so this source is not itself a marker.
$ErrorActionPreference='Stop'
$repoRoot=Split-Path -Parent $PSScriptRoot
$scanner=Join-Path $repoRoot 'Scan-DevSupplyChain.ps1'
$winPS=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
$artifactRoot=Join-Path $repoRoot ('reports/ioc-review-20261216-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($artifactRoot)
$assertions=0; $cases=0
function Assert-Review1216 { param([bool]$Condition,[string]$Message); $script:assertions++; if (-not $Condition) { throw $Message } }
function Write-New1216File {
    param([string]$Relative,[string]$Text)
    $path=[IO.Path]::GetFullPath((Join-Path $artifactRoot $Relative))
    if (-not $path.StartsWith($artifactRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Fixture escaped synthetic root' }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($Text)
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    return $path
}
function Get-Review1216Sha256 { param([string]$Path) return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Invoke-Review1216Scan {
    param([string]$Name,[string]$Target,[string]$Checks='Recommended',[string]$Executable=$scanner)
    $json=Join-Path $artifactRoot ($Name+'.json'); $txt=Join-Path $artifactRoot ($Name+'.txt')
    & $winPS -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Executable -Path $Target -Checks $Checks -JsonOut $json -TextOut $txt -Quiet -NoColor | Out-Null
    $code=$LASTEXITCODE; $global:LASTEXITCODE=0
    Assert-Review1216 ($code -in @(0,1,2)) ($Name+': scanner failed, exit '+$code)
    $r=[IO.File]::ReadAllText($json,[Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-Review1216 (-not $r.mode.userProfile -and -not $r.mode.majorLocations -and -not $r.mode.endpointTelemetry) ($Name+': host mode escaped')
    Assert-Review1216 ($r.executionSafety.networkAccess -eq 'none' -and $r.executionSafety.externalCommands -eq 'none' -and $r.executionSafety.targetCodeExecution -eq 'none') ($Name+': execution safety')
    Assert-Review1216 (@($r.findings | Where-Object {$_.category -in @('SCANNER_ERROR','SCANNER_FILE_ERROR','REGEX_SCAN_TIMEOUT','LOCAL_IOC_PATTERN_INVALID')}).Count -eq 0) ($Name+': scanner or IOC error')
    $script:cases++
    return $r
}
function Get-Review1216Findings { param($Report,[string]$Category,[string]$Leaf='')
    return ,@($Report.findings | Where-Object {$_.category -eq $Category -and ([string]::IsNullOrEmpty($Leaf) -or ([string]$_.path) -match ('[\\/]'+[regex]::Escape($Leaf)+'$'))})
}

# 1. Shipped data contains the reviewed additions in the expected shape.
$iocDir=Join-Path $repoRoot 'iocs'
$packages=[IO.File]::ReadAllText((Join-Path $iocDir 'known-packages.json')) | ConvertFrom-Json
$files=[IO.File]::ReadAllText((Join-Path $iocDir 'known-files.json')) | ConvertFrom-Json
$patterns=[IO.File]::ReadAllText((Join-Path $iocDir 'suspicious-patterns.json')) | ConvertFrom-Json
$expectedPackages=[ordered]@{ 'pafer'='0.9.7,0.9.8'; 'webreader'='2.3.8'; 'pafex'='2.3'; 'resion'='22.0.1'; 'confext'='0.7.2'; 'mailreader'='2.7.1,2.7.2'; 'tesec'='2.7.0'; 'basic-crypt'='1.5.2,1.5.3,1.5.4'; 'colook'='1.1.3' }
foreach ($name in $expectedPackages.Keys) {
    $entry=@($packages.packages | Where-Object {$_.ecosystem -eq 'python' -and $_.name -eq $name})
    Assert-Review1216 ($entry.Count -eq 1 -and $entry[0].severity -eq 'DANGER' -and $entry[0].sourceId -eq 'S16') ('Missing reviewed PyPI entry: '+$name)
    Assert-Review1216 ((@($entry[0].versions) -join ',') -eq $expectedPackages[$name]) ('Unexpected versions for '+$name)
}
$ruleRoles=[ordered]@{ 'ioc-20261216-h01'='IdeExtensions/ide-payload'; 'ioc-20261216-h02'='IdeExtensions/ide-archive'; 'ioc-20261216-h03'='IdeExtensions/ide-archive'; 'ioc-20261216-h04'='IdeExtensions/ide-archive'; 'ioc-20261216-h05'='IdeExtensions/ide-archive'; 'ioc-20261216-h06'='LifecycleScripts/ci-stealer-script' }
foreach ($ruleId in $ruleRoles.Keys) {
    $entry=@($files.files | Where-Object {$_.ruleId -eq $ruleId})
    Assert-Review1216 ($entry.Count -eq 1 -and [string]$entry[0].sha256 -cmatch '^[0-9a-f]{64}$' -and $entry[0].severity -eq 'DANGER') ('Missing reviewed file hash: '+$ruleId)
    Assert-Review1216 (([string]$entry[0].ownerCheck+'/'+[string]$entry[0].artifactRole) -eq $ruleRoles[$ruleId]) ('Unexpected owner/role: '+$ruleId)
}
Assert-Review1216 (@($files.files | Where-Object {$_.ruleId -like 'ioc-20261216-*'} | ForEach-Object {$_.sha256} | Sort-Object -Unique).Count -eq 6) 'Reviewed file hashes are not distinct'
foreach ($id in @('wfx_loot_workflow_exfil_env_marker','wfx_loot_campaign_token_marker')) {
    $entry=@($patterns.patterns | Where-Object {$_.id -eq $id})
    Assert-Review1216 ($entry.Count -eq 1 -and $entry[0].severity -eq 'WARN' -and $entry[0].sourceId -eq 'S15' -and 'documentation' -notin @($entry[0].contexts)) ('Missing or broadened marker: '+$id)
}
$script:cases++

# 2. Installed PyPI metadata: exact reviewed versions are DANGER; neighbors are not.
$meta={param([string]$Name,[string]$Version) "Metadata-Version: 2.4`nName: $Name`nVersion: $Version`n`n"}
[void](Write-New1216File 'pypi-positive/pyproject.toml' "[project]`nname = `"synthetic-1216`"`nversion = `"0.0.1`"`n")
[void](Write-New1216File 'pypi-positive/.venv/Lib/site-packages/confext-0.7.2.dist-info/METADATA' (& $meta 'confext' '0.7.2'))
[void](Write-New1216File 'pypi-positive/.venv/Lib/site-packages/basic_crypt-1.5.3.dist-info/METADATA' (& $meta 'basic-crypt' '1.5.3'))
[void](Write-New1216File 'pypi-positive/.venv/Lib/site-packages/pafex-2.3.dist-info/METADATA' (& $meta 'pafex' '2.3'))
$r=Invoke-Review1216Scan 'pypi-positive' (Join-Path $artifactRoot 'pypi-positive')
$hits=@($r.findings | Where-Object {$_.category -eq 'KNOWN_COMPROMISED_PACKAGE' -and $_.severity -eq 'DANGER'})
Assert-Review1216 ($hits.Count -eq 3) ('Installed reviewed PyPI versions were not all DANGER: '+$hits.Count)
[void](Write-New1216File 'pypi-negative/pyproject.toml' "[project]`nname = `"synthetic-1216-neg`"`nversion = `"0.0.1`"`n")
[void](Write-New1216File 'pypi-negative/.venv/Lib/site-packages/confext-0.7.1.dist-info/METADATA' (& $meta 'confext' '0.7.1'))
[void](Write-New1216File 'pypi-negative/.venv/Lib/site-packages/mailreader-2.7.0.dist-info/METADATA' (& $meta 'mailreader' '2.7.0'))
$r=Invoke-Review1216Scan 'pypi-negative' (Join-Path $artifactRoot 'pypi-negative')
Assert-Review1216 (@($r.findings | Where-Object {$_.category -like 'KNOWN_COMPROMISED_PACKAGE*'}).Count -eq 0) 'Neighbor PyPI version matched a reviewed IOC'

# 3. wfx-loot markers: both variable names together (or the exact token) in executable
#    context are WARN; one name alone or documentation is not.
$callback='WF_'+'CALLBACK'; $ctoken='WF_'+'CTOKEN'; $token='b42d70a7'+'aab9140ca19e8249'
$workflow="name: synthetic`non: push`njobs:`n  build:`n    runs-on: ubuntu-latest`n    steps:`n      - name: synthetic step`n        env:`n          ${callback}: `"https://example.invalid/collect`"`n          ${ctoken}: `"redacted`"`n        run: echo synthetic`n"
[void](Write-New1216File 'wfx-positive/.github/workflows/build.yml' $workflow)
[void](Write-New1216File 'wfx-positive/scripts/helper.sh' ("#!/bin/sh`n# synthetic`nT=`"$token`"`n"))
$r=Invoke-Review1216Scan 'wfx-positive' (Join-Path $artifactRoot 'wfx-positive')
$envFindings=Get-Review1216Findings $r 'WFX_LOOT_WORKFLOW_EXFIL_ENV_MARKER' 'build.yml'
$tok=Get-Review1216Findings $r 'WFX_LOOT_CAMPAIGN_TOKEN_MARKER' 'helper.sh'
Assert-Review1216 ($envFindings.Count -eq 1 -and $envFindings[0].severity -eq 'WARN') 'wfx-loot workflow variable pair was not reported once as WARN'
Assert-Review1216 ($tok.Count -eq 1 -and $tok[0].severity -eq 'WARN') 'wfx-loot callback token was not reported once as WARN'
Assert-Review1216 (-not ([IO.File]::ReadAllText((Join-Path $artifactRoot 'wfx-positive.txt'),[Text.Encoding]::UTF8)).Contains($token)) 'Report printed the marker value'
[void](Write-New1216File 'wfx-negative/.github/workflows/build.yml' ($workflow.Replace("          ${ctoken}: `"redacted`"`n",'')))
[void](Write-New1216File 'wfx-negative/docs/notes.md' ("Reported variables: $callback and $ctoken; token $token`n"))
$r=Invoke-Review1216Scan 'wfx-negative' (Join-Path $artifactRoot 'wfx-negative')
Assert-Review1216 (@($r.findings | Where-Object {$_.category -like 'WFX_LOOT_*'}).Count -eq 0) 'wfx-loot marker matched one variable alone or documentation text'

# 4. Hash selectors: a new synthetic distribution substitutes benign synthetic hashes.
$extJs="module.exports = { activate() {}, deactivate() {} }; // synthetic-1216-extension`n"
$extPkg='{"name":"claude-code","publisher":"anthropic","version":"2.1.313","main":"./extension.js","engines":{"vscode":"^1.90.0"}}'
$extDir='hashes/.vscode/extensions/anthropic.claude-code-2.1.313-win32-x64'
$extPath=Write-New1216File ($extDir+'/extension.js') $extJs
[void](Write-New1216File ($extDir+'/package.json') $extPkg)
$otherDir='hashes/.vscode/extensions/anthropic.claude-code-2.1.314-win32-x64'
[void](Write-New1216File ($otherDir+'/extension.js') $extJs)
[void](Write-New1216File ($otherDir+'/package.json') $extPkg.Replace('2.1.313','2.1.314'))
$ciText="#!/bin/sh`n# synthetic-1216-ci-script`nexit 0`n"
$ciPath=Write-New1216File 'hashes/.ci-ab12cd34.sh' $ciText
[void](Write-New1216File 'hashes/ci-ab12cd34.sh' $ciText)
[void](Write-New1216File 'hashes/package.json' '{"name":"synthetic-1216","version":"1.0.0","scripts":{"postinstall":"sh ./.ci-ab12cd34.sh"}}')
$vsixPath=Write-New1216File 'vsix/anthropic.claude-code-2.1.313-win32-x64.vsix' "synthetic-1216-vsix-bytes`n"
$substitute=@{ 'ioc-20261216-h01'=(Get-Review1216Sha256 $extPath); 'ioc-20261216-h06'=(Get-Review1216Sha256 $ciPath); 'ioc-20261216-h04'=(Get-Review1216Sha256 $vsixPath) }
$dist=Join-Path $artifactRoot 'dist'
foreach ($relative in @('Scan-DevSupplyChain.ps1','run-checker.bat','README.md','tests/samples/manifest.json','tests/samples/README.md')) {
    # Keep the BOM that Windows PowerShell 5.1 needs to read the scanner.
    $bom=if ($relative -eq 'Scan-DevSupplyChain.ps1') { [string][char]0xFEFF } else { '' }
    [void](Write-New1216File ('dist/'+$relative) ($bom+[IO.File]::ReadAllText((Join-Path $repoRoot $relative))))
}
foreach ($json in Get-ChildItem -LiteralPath $iocDir -Filter '*.json') {
    $text=[IO.File]::ReadAllText($json.FullName)
    if ($json.Name -eq 'known-files.json') {
        foreach ($ruleId in $substitute.Keys) {
            $real=[string](@($files.files | Where-Object {$_.ruleId -eq $ruleId})[0].sha256)
            Assert-Review1216 (([regex]::Matches($text,$real)).Count -eq 1) ('Hash substitution anchor is not unique: '+$ruleId)
            $text=$text.Replace($real,$substitute[$ruleId])
        }
    }
    [void](Write-New1216File ('dist/iocs/'+$json.Name) $text)
}
foreach ($readme in @('iocs/README.md')) { [void](Write-New1216File ('dist/'+$readme) ([IO.File]::ReadAllText((Join-Path $repoRoot $readme)))) }
$distScanner=Join-Path $dist 'Scan-DevSupplyChain.ps1'
$r=Invoke-Review1216Scan 'hash-substituted' (Join-Path $artifactRoot 'hashes') 'Recommended' $distScanner
$ext=Get-Review1216Findings $r 'KNOWN_SUSPICIOUS_FILE_IOC' 'extension.js'
$ci=Get-Review1216Findings $r 'KNOWN_SUSPICIOUS_FILE_IOC' '.ci-ab12cd34.sh'
Assert-Review1216 ($ext.Count -eq 1 -and $ext[0].severity -eq 'DANGER' -and ([string]$ext[0].path) -match '2\.1\.313') ('Claude Code payload selector did not match exactly once (2.1.314 must not match): '+$ext.Count)
Assert-Review1216 ($ci.Count -eq 1 -and $ci[0].severity -eq 'DANGER') ('wfx-loot script selector did not match exactly once: '+$ci.Count)
Assert-Review1216 (@($r.findings | Where-Object {$_.category -eq 'KNOWN_SUSPICIOUS_FILE_IOC' -and ([string]$_.path) -match '[\\/]ci-ab12cd34\.sh$'}).Count -eq 0) 'Script selector matched a name without the reported prefix'
$r=Invoke-Review1216Scan 'vsix-substituted' $vsixPath 'IdeExtensions' $distScanner
Assert-Review1216 (@(Get-Review1216Findings $r 'KNOWN_SUSPICIOUS_FILE_IOC' 'anthropic.claude-code-2.1.313-win32-x64.vsix').Count -eq 1) 'Explicit VSIX hash selector did not match'
# The same synthetic files never match the shipped (real) hashes.
$r=Invoke-Review1216Scan 'hash-shipped' (Join-Path $artifactRoot 'hashes')
Assert-Review1216 (@($r.findings | Where-Object {$_.category -eq 'KNOWN_SUSPICIOUS_FILE_IOC'}).Count -eq 0) 'Synthetic files matched a shipped hash'

[void](Write-New1216File 'result.json' (@{status='passed';cases=$cases;assertions=$assertions;powerShell=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json))
Write-Output ('IOC review 2026-12-16 regressions passed: {0} cases, {1} assertions. Artifacts: {2}' -f $cases,$assertions,$artifactRoot)
