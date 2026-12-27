[CmdletBinding()]
param()
# Regression for the December 27, 2026 IOC additions: the March 2026 Trivy Action
# incident (S18), 99 PyPI loader packages (S17) and one IDE extension identity
# (S19). Every fixture is synthetic and created under reports/. Workflows,
# package metadata and extension manifests are only read, never executed.
$ErrorActionPreference='Stop'
$repoRoot=Split-Path -Parent $PSScriptRoot
$scanner=Join-Path $repoRoot 'Scan-DevSupplyChain.ps1'
$winPS=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
$artifactRoot=Join-Path $repoRoot ('reports/ioc-additions-20261227-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($artifactRoot)
$assertions=0; $cases=0
function Assert-Add1227 { param([bool]$Condition,[string]$Message); $script:assertions++; if (-not $Condition) { throw $Message } }
function Write-New1227File {
    param([string]$Relative,[string]$Text)
    $path=[IO.Path]::GetFullPath((Join-Path $artifactRoot $Relative))
    if (-not $path.StartsWith($artifactRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Fixture escaped synthetic root' }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($Text)
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    return $path
}
function Invoke-Add1227Scan {
    param([string]$Name,[string]$Target,[string]$Checks='Recommended',[string]$Executable=$scanner)
    $json=Join-Path $artifactRoot ($Name+'.json'); $txt=Join-Path $artifactRoot ($Name+'.txt')
    & $winPS -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Executable -Path $Target -Checks $Checks -JsonOut $json -TextOut $txt -Quiet -NoColor | Out-Null
    $code=$LASTEXITCODE; $global:LASTEXITCODE=0
    Assert-Add1227 ($code -in @(0,1,2)) ($Name+': scanner failed, exit '+$code)
    $r=[IO.File]::ReadAllText($json,[Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-Add1227 (-not $r.mode.userProfile -and -not $r.mode.majorLocations -and -not $r.mode.endpointTelemetry) ($Name+': host mode escaped')
    Assert-Add1227 ($r.executionSafety.networkAccess -eq 'none' -and $r.executionSafety.externalCommands -eq 'none' -and $r.executionSafety.targetCodeExecution -eq 'none') ($Name+': execution safety')
    Assert-Add1227 (@($r.findings | Where-Object {$_.category -in @('SCANNER_ERROR','SCANNER_FILE_ERROR','REGEX_SCAN_TIMEOUT','LOCAL_IOC_PATTERN_INVALID')}).Count -eq 0) ($Name+': scanner or IOC error')
    $script:cases++
    return $r
}
function Get-Add1227Findings { param($Report,[string]$Category,[string]$SourceId='') return ,@($Report.findings | Where-Object {$_.category -eq $Category -and ([string]::IsNullOrEmpty($SourceId) -or $_.sourceId -eq $SourceId)}) }
function New-Add1227Workflow {
    param([string[]]$Uses)
    $lines=@('name: synthetic','on: push','jobs:','  scan:','    runs-on: ubuntu-latest','    steps:')
    foreach ($use in $Uses) { $lines+=('      - uses: '+$use) }
    return ([string]::Join("`n",[string[]]$lines)+"`n")
}
$iocDir=Join-Path $repoRoot 'iocs'
$actionData=[IO.File]::ReadAllText((Join-Path $iocDir 'known-actions.json')) | ConvertFrom-Json
$packageData=[IO.File]::ReadAllText((Join-Path $iocDir 'known-packages.json')) | ConvertFrom-Json
$extensionData=[IO.File]::ReadAllText((Join-Path $iocDir 'known-extensions.json')) | ConvertFrom-Json

# 1. Shipped data has the reviewed shape.
$trivy=@($actionData.actions | Where-Object {$_.repository -eq 'aquasecurity/trivy-action'})
$setup=@($actionData.actions | Where-Object {$_.repository -eq 'aquasecurity/setup-trivy'})
Assert-Add1227 ($trivy.Count -eq 1 -and $setup.Count -eq 1 -and $trivy[0].sourceId -eq 'S18' -and $setup[0].sourceId -eq 'S18') 'Trivy Action entries are missing or duplicated'
Assert-Add1227 (@($trivy[0].compromisedCommits | Sort-Object -Unique).Count -eq 75 -and @($trivy[0].compromisedRefs | Sort-Object -Unique).Count -eq 75) 'Unexpected trivy-action indicator count'
Assert-Add1227 (@($setup[0].compromisedCommits | Sort-Object -Unique).Count -eq 7 -and (@($setup[0].compromisedRefs) -join ',') -ceq 'v0.2.0,v0.2.1,v0.2.2,v0.2.3,v0.2.4,v0.2.5') 'Unexpected setup-trivy indicators'
# The maintainers republished the original commits with a v prefix; 0.35.0 was never replaced.
Assert-Add1227 (@($trivy[0].compromisedRefs | Where-Object {$_ -cnotmatch '^0\.[0-9]+\.[0-9]+$' -or $_ -eq '0.35.0'}).Count -eq 0) 'A safe trivy-action tag is listed as affected'
$voice=@($packageData.packages | Where-Object {[string]$_.sourceId -eq 'S17'})
$pairs=0; foreach ($entry in $voice) { $pairs+=@($entry.versions).Count }
Assert-Add1227 ($voice.Count -eq 99 -and @($voice | ForEach-Object {$_.name} | Sort-Object -Unique).Count -eq 99 -and $pairs -eq 119) ('Unexpected PyPI loader inventory: '+$voice.Count+' names, '+$pairs+' pairs')
foreach ($entry in $voice) {
    Assert-Add1227 ($entry.ecosystem -eq 'python' -and $entry.severity -eq 'DANGER' -and $entry.evidenceBasis -eq 'primary-report-exact' -and $entry.sourceReviewedAt -eq '2026-12-27' -and [string]$entry.notes -cmatch 'MAL-2026-[0-9]+') ('Unexpected PyPI loader entry: '+$entry.name)
}
foreach ($id in @('floktokbok.autoimport','floktokbok.autoimport-smart-tool')) {
    $entry=@($extensionData.extensions | Where-Object {$_.id -eq $id})
    Assert-Add1227 ($entry.Count -eq 1 -and $entry[0].severity -eq 'DANGER' -and (@($entry[0].versions) -join ',') -eq '*') ('Missing extension identity: '+$id)
}
$script:cases++

# 2. Trivy Actions: every reported commit is DANGER and every historical tag is WARN.
$uses=@()
foreach ($action in @($trivy[0],$setup[0])) { foreach ($ref in @($action.compromisedCommits)+@($action.compromisedRefs)) { $uses+=($action.repository+'@'+$ref) } }
[void](Write-New1227File 'trivy-positive/.github/workflows/scan.yml' (New-Add1227Workflow $uses))
$r=Invoke-Add1227Scan 'trivy-positive' (Join-Path $artifactRoot 'trivy-positive') 'CiCd'
$commits=Get-Add1227Findings $r 'GITHUB_ACTIONS_KNOWN_COMPROMISED_COMMIT'
$refs=Get-Add1227Findings $r 'GITHUB_ACTIONS_HISTORICALLY_COMPROMISED_REF'
Assert-Add1227 ($commits.Count -eq 82 -and @($commits | Where-Object {$_.severity -ne 'DANGER'}).Count -eq 0) ('Reported commits were not all DANGER once: '+$commits.Count)
Assert-Add1227 ($refs.Count -eq 81 -and @($refs | Where-Object {$_.severity -ne 'WARN' -or $_.evidence -notmatch 'currentTarget=unverified' -or $_.evidence -match 'blocked-tos'}).Count -eq 0) ('Historical tags were not all WARN once: '+$refs.Count)

# Safe or unrelated references: the untouched 0.35.0 tag, republished v tags, the
# re-created setup-trivy v0.2.6, a neighboring commit, and another owner.
$firstBad=[string]@($trivy[0].compromisedCommits)[0]
$neighbor=$firstBad.Substring(0,39)+$(if ($firstBad.EndsWith('0')) {'1'} else {'0'})
$safe=@('aquasecurity/trivy-action@0.35.0','aquasecurity/trivy-action@v0.35.0','aquasecurity/trivy-action@v0.34.0','aquasecurity/trivy-action@v0.0.1','aquasecurity/trivy-action@0.34.3','aquasecurity/setup-trivy@v0.2.6','aquasecurity/setup-trivy@0.2.3',('aquasecurity/trivy-action@'+$neighbor),'synthetic-owner/trivy-action@0.34.2')
[void](Write-New1227File 'trivy-negative/.github/workflows/scan.yml' (New-Add1227Workflow $safe))
$r=Invoke-Add1227Scan 'trivy-negative' (Join-Path $artifactRoot 'trivy-negative') 'CiCd'
Assert-Add1227 (@($r.findings | Where-Object {$_.category -in @('GITHUB_ACTIONS_KNOWN_COMPROMISED_COMMIT','GITHUB_ACTIONS_HISTORICALLY_COMPROMISED_REF')}).Count -eq 0) 'A safe or unrelated Trivy reference matched an incident indicator'
Assert-Add1227 (@($r.findings | Where-Object {$_.severity -eq 'DANGER'}).Count -eq 0) 'A safe Trivy reference was reported as DANGER'

# 3. PyPI loaders: every exact version pinned in a lockfile and installed metadata
#    is DANGER; neighboring versions and similar names are not.
$lock=@('version = 1')
foreach ($entry in $voice) { foreach ($version in @($entry.versions)) { $lock+=@('','[[package]]',('name = "'+$entry.name+'"'),('version = "'+$version+'"')) } }
[void](Write-New1227File 'pypi-lock/uv.lock' ([string]::Join("`n",[string[]]$lock)+"`n"))
$r=Invoke-Add1227Scan 'pypi-lock' (Join-Path $artifactRoot 'pypi-lock') 'Packages'
$hits=Get-Add1227Findings $r 'KNOWN_COMPROMISED_PACKAGE' 'S17'
Assert-Add1227 ($hits.Count -eq 119 -and @($hits | Where-Object {$_.severity -ne 'DANGER' -or $_.evidence -notmatch 'primary-report-exact' -or $_.evidence -notmatch 'artifactAnalysis=not-performed'}).Count -eq 0) ('Lockfile pairs were not all DANGER once: '+$hits.Count)
$meta={param([string]$Name,[string]$Version) "Metadata-Version: 2.4`nName: $Name`nVersion: $Version`n`n"}
$cpu=@($voice | Where-Object {$_.name -eq 'qwen-tts-cpu'})[0]; $cpuVersion=[string]@($cpu.versions)[0]
[void](Write-New1227File 'pypi-installed/pyproject.toml' "[project]`nname = `"synthetic-1227`"`nversion = `"0.0.1`"`n")
[void](Write-New1227File ('pypi-installed/.venv/Lib/site-packages/qwen_tts_cpu-'+$cpuVersion+'.dist-info/METADATA') (& $meta 'qwen_tts_cpu' $cpuVersion))
$r=Invoke-Add1227Scan 'pypi-installed' (Join-Path $artifactRoot 'pypi-installed')
$hits=Get-Add1227Findings $r 'KNOWN_COMPROMISED_PACKAGE' 'S17'
Assert-Add1227 ($hits.Count -eq 1 -and $hits[0].severity -eq 'DANGER') 'Installed loader metadata was not DANGER once'
[void](Write-New1227File 'pypi-negative/pyproject.toml' "[project]`nname = `"synthetic-1227-neg`"`nversion = `"0.0.1`"`n")
[void](Write-New1227File 'pypi-negative/.venv/Lib/site-packages/qwen_tts_cpu-99.0.0.dist-info/METADATA' (& $meta 'qwen_tts_cpu' '99.0.0'))
[void](Write-New1227File ('pypi-negative/.venv/Lib/site-packages/qwen_tts-'+$cpuVersion+'.dist-info/METADATA') (& $meta 'qwen-tts' $cpuVersion))
$r=Invoke-Add1227Scan 'pypi-negative' (Join-Path $artifactRoot 'pypi-negative')
Assert-Add1227 (@($r.findings | Where-Object {$_.category -like 'KNOWN_COMPROMISED_PACKAGE*'}).Count -eq 0) 'Neighbor version or similar name matched a loader entry'

# 4. IDE extension identities match exactly.
function Write-Add1227Extension { param([string]$Root,[string]$Name) [void](Write-New1227File ($Root+'/.vscode/extensions/floktokbok.'+$Name+'-1.0.0/package.json') (@{name=$Name;publisher='floktokbok';version='1.0.0';main='./extension.js';engines=@{vscode='^1.90.0'}} | ConvertTo-Json)) }
foreach ($name in @('autoimport','autoimport-smart-tool')) { Write-Add1227Extension 'extension-positive' $name }
foreach ($name in @('autoimport-smart','autoimport-smart-tools')) { Write-Add1227Extension 'extension-negative' $name }
$r=Invoke-Add1227Scan 'extension-positive' (Join-Path $artifactRoot 'extension-positive') 'IdeExtensions'
Assert-Add1227 (@($r.findings | Where-Object {$_.severity -eq 'DANGER' -and $_.category -eq 'KNOWN_SUSPICIOUS_IDE_EXTENSION'}).Count -eq 2) 'Extension identities were not both DANGER'
$r=Invoke-Add1227Scan 'extension-negative' (Join-Path $artifactRoot 'extension-negative') 'IdeExtensions'
Assert-Add1227 (@($r.findings | Where-Object {$_.severity -eq 'DANGER'}).Count -eq 0) 'Similar extension identity matched'

# 5. The embedded fallback carries the same Action and extension indicators when the
#    JSON files are absent. Keep the BOM that Windows PowerShell 5.1 needs.
$copy=Write-New1227File 'fallback/Scan-DevSupplyChain.ps1' ([string][char]0xFEFF+[IO.File]::ReadAllText($scanner))
$r=Invoke-Add1227Scan 'fallback-actions' (Join-Path $artifactRoot 'trivy-positive') 'CiCd' $copy
Assert-Add1227 ((Get-Add1227Findings $r 'GITHUB_ACTIONS_KNOWN_COMPROMISED_COMMIT').Count -eq 82 -and (Get-Add1227Findings $r 'GITHUB_ACTIONS_HISTORICALLY_COMPROMISED_REF').Count -eq 81) 'Embedded Trivy Action indicators differ from the JSON data'
$r=Invoke-Add1227Scan 'fallback-extensions' (Join-Path $artifactRoot 'extension-positive') 'IdeExtensions' $copy
Assert-Add1227 (@($r.findings | Where-Object {$_.severity -eq 'DANGER' -and $_.category -eq 'KNOWN_SUSPICIOUS_IDE_EXTENSION'}).Count -eq 2) 'Embedded extension indicators differ from the JSON data'

[void](Write-New1227File 'result.json' (@{status='passed';cases=$cases;assertions=$assertions;powerShell=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json))
Write-Output ('IOC additions 2026-12-27 regressions passed: {0} cases, {1} assertions. Artifacts: {2}' -f $cases,$assertions,$artifactRoot)
