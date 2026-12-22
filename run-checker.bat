@echo off
setlocal

rem Test-only host-root overrides are never inherited by distributed launcher runs.
set "DEV_SUPPLYCHAIN_CHECKER_TEST_NODE_RUNTIME_ROOTS="
set "DEV_SUPPLYCHAIN_CHECKER_TEST_NPM_GLOBAL_ROOTS="
set "DEV_SUPPLYCHAIN_CHECKER_TEST_NPM_CACHE_ROOTS="
set "DEV_SUPPLYCHAIN_CHECKER_TEST_HTTP2SHELL_ROOTS="

set "BASE=%~dp0"
set "POWERSHELL_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SCRIPT=%BASE%Scan-DevSupplyChain.ps1"
set "REPORTS=%BASE%reports"
set "MANIFEST=%BASE%tests\samples\manifest.json"
set "IOCDIR=%BASE%iocs"
set "CAMPAIGNIOC=%IOCDIR%\campaign-keyv-chaindrop-20260806.json"
set "MODE=%~1"
set "TARGET=%~2"
set "ARG3=%~3"
set "ARG4=%~4"
set "ARG5=%~5"
set "CHECKS=Recommended"
set "NO_PAUSE="
set "DETAIL_ARG="
set "UI_JA="
set "PROMPT_SHOWN="
set "MENU_RUN="
set "LEAVE_CODE=0"

if not exist "%POWERSHELL_EXE%" (
  echo ERROR: Windows PowerShell 5.1 was not found at the expected system path.
  exit /b 3
)

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('help','/?','-h','--help','current','path','deep','packages','ai','cicd','npmstatic','major','userprofile','full','http2shell','http2shellpc','--no-pause','--detail'); $flags=@('','--no-pause','--detail'); if((-not [string]::IsNullOrEmpty($env:MODE) -and $allowed -inotcontains $env:MODE) -or ($flags -inotcontains [string]$env:ARG3) -or ($flags -inotcontains [string]$env:ARG4) -or (-not [string]::IsNullOrEmpty($env:ARG5)) -or (-not [string]::IsNullOrEmpty($env:TARGET) -and $env:TARGET.IndexOf([char]34) -ge 0)){exit 4}"
if errorlevel 1 (
  echo ERROR: Unsupported mode, extra argument, or quoted target path.
  exit /b 4
)

if /I "%MODE%"=="--no-pause" (
  set "NO_PAUSE=1"
  set "MODE="
)
if /I "%MODE%"=="--detail" (
  set "DETAIL_ARG=-VerboseProgress"
  set "MODE="
)
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:TARGET -ieq '--no-pause'){exit 10}; if($env:TARGET -ieq '--detail'){exit 11}; exit 0"
set "TARGET_FLAG=%ERRORLEVEL%"
if "%TARGET_FLAG%"=="10" (
  set "NO_PAUSE=1"
  set "TARGET="
)
if "%TARGET_FLAG%"=="11" (
  set "DETAIL_ARG=-VerboseProgress"
  set "TARGET="
)
if /I "%ARG3%"=="--no-pause" set "NO_PAUSE=1"
if /I "%ARG4%"=="--no-pause" set "NO_PAUSE=1"
if /I "%ARG3%"=="--detail" set "DETAIL_ARG=-VerboseProgress"
if /I "%ARG4%"=="--detail" set "DETAIL_ARG=-VerboseProgress"

if /I "%MODE%"=="help" goto Usage
if /I "%MODE%"=="/?" goto Usage
if /I "%MODE%"=="-h" goto Usage
if /I "%MODE%"=="--help" goto Usage

if not exist "%SCRIPT%" (
  echo ERROR: Scanner script was not found.
  echo Expected: "%SCRIPT%"
  set "LEAVE_CODE=4"
  goto Leave
)

rem Japanese Windows shows Japanese text, which the scanner prints because this
rem file stays ASCII. The detailed technical display is always English.
rem DEV_SUPPLYCHAIN_CHECKER_LANG=en or ja overrides the Windows display language.
if defined DETAIL_ARG goto LanguageReady
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$l=$env:DEV_SUPPLYCHAIN_CHECKER_LANG; if($l -ieq 'ja' -or ($l -ine 'en' -and (Get-UICulture).TwoLetterISOLanguageName -eq 'ja')){exit 0}else{exit 1}" <nul
if not errorlevel 1 set "UI_JA=1"
:LanguageReady

set "DIST_WARN="
if not exist "%BASE%README.md" set "DIST_WARN=1"
if not exist "%MANIFEST%" set "DIST_WARN=1"
if not exist "%IOCDIR%\" set "DIST_WARN=1"
if not exist "%CAMPAIGNIOC%" set "DIST_WARN=1"

if defined DIST_WARN (
  echo WARNING: This checker folder looks incomplete.
  echo.
  echo Expected scanner path: "%SCRIPT%"
  echo Expected README: "%BASE%README.md"
  echo Expected IOC folder: "%IOCDIR%"
  echo Expected campaign IOC: "%CAMPAIGNIOC%"
  echo Expected sample manifest: "%MANIFEST%"
  echo.
  echo Use the extracted release folder and run this run-checker.bat for distributed use.
  echo A script-only copy can still run, but sample-skip and IOC context may be less clear.
  echo.
  if defined NO_PAUSE (
    echo Non-interactive execution requires a complete distribution.
    set "LEAVE_CODE=4"
    goto Leave
  )
  set "DIST_CONFIRM="
  set /p "DIST_CONFIRM=Type YES to continue anyway: "
  "%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:DIST_CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
  if errorlevel 1 (
    echo Cancelled.
    set "LEAVE_CODE=4"
    goto Leave
  )
)

rem Compare the working folder with this checker's own folder. BASE ends with a
rem backslash; CD ends with one only at a drive root.
set "CWD_SLASH=%CD%\"
if "%CD:~-1%"=="\" set "CWD_SLASH=%CD%"
set "CWD_IS_CHECKER="
if /I "%CWD_SLASH%"=="%BASE%" set "CWD_IS_CHECKER=1"

if /I "%MODE%"=="current" goto ScanCurrent
if /I "%MODE%"=="path" goto ScanPath
if /I "%MODE%"=="deep" goto ScanDeep
if /I "%MODE%"=="packages" goto ScanPackages
if /I "%MODE%"=="ai" goto ScanAi
if /I "%MODE%"=="cicd" goto ScanCiCd
if /I "%MODE%"=="npmstatic" goto ScanNpmStatic
if /I "%MODE%"=="major" goto ScanMajor
if /I "%MODE%"=="userprofile" goto ScanUserProfile
if /I "%MODE%"=="full" goto ScanFull
if /I "%MODE%"=="http2shell" goto ScanHttp2Shell
if /I "%MODE%"=="http2shellpc" goto ScanHttp2ShellHost

:Menu
call :Ja Menu AskMode
if not errorlevel 1 goto MenuShown
echo Dev Supply Chain IOC Checker
echo.
echo Current folder: "%CD%"
if defined CWD_IS_CHECKER echo This is the checker's own folder. Choose 2 to scan your project folder.
echo.
echo 1. Recommended project scan - current folder
echo 2. Scan selected path - choose folder, then Recommended or Deep
echo 3. Package / Node runtime risks - current folder
echo 4. AI / MCP / IDE config risks only - current folder
echo 5. CI/CD and hooks risks only - current folder
echo 6. npm global/cache static check - PC metadata; confirm
echo 7. Major PC locations scan - PC folders/profile; confirm
echo 8. Custom checks for current folder - advanced
echo 9. Comprehensive bounded scan ^(target + major locations + profile + endpoint^) - confirm
echo 11. Special audit: HTTP2Shell / CVE-2026-111497 - folder or confirmed PC metadata
echo 0. Exit
echo.
echo Start with 1 for the current folder, or 2 to select your project folder.
echo Modes 6, 7, and 9 read PC locations outside the project. Mode 9 also reads endpoint logs.
echo Deep in mode 2 is separate and requires confirmation.
echo Ctrl+C interrupts the scan; review Execution and Completion in any saved report.
echo.
:MenuShown
set "MODE="
call :Ask MODE AskMode "Select mode: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('0','1','2','3','4','5','6','7','8','9','10','11'); if($allowed -notcontains $env:MODE){exit 4}"
if errorlevel 1 (
  call :Say UnknownSelection "Unknown selection."
  goto Menu
)

set "MENU_RUN=1"
if "%MODE%"=="0" exit /b 0
if "%MODE%"=="1" goto ScanCurrent
if "%MODE%"=="2" goto PromptPath
if "%MODE%"=="3" goto ScanPackages
if "%MODE%"=="4" goto ScanAi
if "%MODE%"=="5" goto ScanCiCd
if "%MODE%"=="6" goto ScanNpmStatic
if "%MODE%"=="7" goto ScanMajor
if "%MODE%"=="8" goto PromptCustomChecks
if "%MODE%"=="9" goto ScanFull
if "%MODE%"=="10" exit /b 0
if "%MODE%"=="11" goto PromptHttp2Shell

echo Unknown selection.
goto Menu

:Usage
echo Usage:
echo   run-checker.bat
echo   run-checker.bat current [path] [--no-pause]
echo   run-checker.bat path ^<path^> [--no-pause]
echo   run-checker.bat deep ^<path^>
echo   run-checker.bat packages [path] [--no-pause]
echo   run-checker.bat ai [path] [--no-pause]
echo   run-checker.bat cicd [path] [--no-pause]
echo   run-checker.bat http2shell [path] [--no-pause]
echo   run-checker.bat http2shellpc  ^(known PC metadata; confirmation required^)
echo   run-checker.bat npmstatic
echo   run-checker.bat major
echo   run-checker.bat userprofile
echo   run-checker.bat full [path]  ^(bounded comprehensive scan; not full-disk or Deep^)
echo.
echo deep, npmstatic, major, userprofile, full, and http2shellpc modes require typing YES and do not support --no-pause.
echo Add --detail to any scan for the English technical display with phases, timings and per-file progress.
exit /b 0

:PromptPath
call :PromptFolder AskPath "Path to scan: "
if errorlevel 1 goto CancelLeave
:PromptTraversal
call :Ja Traversal AskTraversal
if not errorlevel 1 goto TraversalShown
echo.
echo 1. Recommended traversal
echo 2. Deep traversal ^(dependencies, build, and cache; higher load^)
:TraversalShown
set "TRAVERSAL="
call :Ask TRAVERSAL AskTraversal "Traversal mode [1]: "
rem Empty input keeps the variable undefined; use the default shown in brackets.
if not defined TRAVERSAL set "TRAVERSAL=1"
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if(@('','1','2') -notcontains $env:TRAVERSAL){exit 4}"
if errorlevel 1 (
  call :Say BadTraversal "Unsupported traversal selection. Enter 1 or 2."
  goto PromptTraversal
)
if "%TRAVERSAL%"=="2" goto ConfirmDeep
goto RunPath

:ScanCurrent
if defined TARGET goto RunPath
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:ScanPath
if not defined TARGET (
  echo Path mode requires a target path.
  set "LEAVE_CODE=4"
  goto Leave
)
goto RunPath

:RunPath
if not defined CHECKS set "CHECKS=Recommended"
call :ValidateTarget
if errorlevel 1 (
  set "LEAVE_CODE=4"
  goto Leave
)
call :PrepareTargetArg
call :Ja RunInfo
if not errorlevel 1 goto RunInfoShown
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: "%TARGET%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
:RunInfoShown
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Path "%TARGET_ARG%" ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ScanPackages
set "CHECKS=Packages,LifecycleScripts,NodeRuntime,InvisibleUnicode,ScannerSelf"
if defined TARGET goto RunPath
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:ScanDeep
if not defined TARGET (
  echo Deep mode requires a target path.
  set "LEAVE_CODE=4"
  goto Leave
)
goto ConfirmDeep

:ConfirmDeep
set "CHECKS=Recommended"
call :ValidateTarget
if errorlevel 1 (
  set "LEAVE_CODE=4"
  goto Leave
)
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for Deep traversal.
  set "LEAVE_CODE=4"
  goto Leave
)
if not exist "%TARGET%" (
  echo ERROR: Deep target path was not found: "%TARGET%"
  set "LEAVE_CODE=4"
  goto Leave
)
call :PrepareTargetArg
call :Ja DeepInfo AskConfirm
if not errorlevel 1 goto DeepInfoShown
echo.
echo Deep traversal enters dependency, build, and cache directories that a recommended scan skips.
echo It remains read-only and does not add npm global/cache, user profile, or endpoint telemetry.
echo Scanner path: "%SCRIPT%"
echo Target path: "%TARGET%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo MaxFiles: 200000
echo.
:DeepInfoShown
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave
goto RunDeep

:RunDeep
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Path "%TARGET_ARG%" ^
  -Deep ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ScanAi
set "CHECKS=AiMcp,IdeExtensions,InvisibleUnicode,SecretsInventory,ScannerSelf"
if defined TARGET goto RunPath
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:ScanCiCd
set "CHECKS=CiCd,HooksAndTasks,InvisibleUnicode,ScannerSelf"
if defined TARGET goto RunPath
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:PromptCustomChecks
call :Ja CustomChecks AskChecks
if not errorlevel 1 goto CustomChecksShown
echo.
echo Available checks:
echo   Packages,LifecycleScripts,NodeRuntime,InvisibleUnicode,CiCd,AiMcp,IdeExtensions,HooksAndTasks,SecretsInventory,ScannerSelf
echo Host-scoped npm checks are available only through confirmed modes 6, 7, and 9.
echo Example:
echo   Packages,AiMcp,CiCd
echo.
:CustomChecksShown
set "CHECKS="
call :Ask CHECKS AskChecks "Checks to run: "
if not defined CHECKS goto CancelLeave
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('Packages','LifecycleScripts','NodeRuntime','InvisibleUnicode','CiCd','AiMcp','IdeExtensions','HooksAndTasks','SecretsInventory','ScannerSelf','Recommended'); foreach($item in @($env:CHECKS -split ',')){if($allowed -notcontains $item.Trim()){exit 4}}"
if errorlevel 1 (
  call :Say BadChecks "Unsupported or unsafe check list. Use names from the list above, separated by commas."
  goto PromptCustomChecks
)
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:ScanNpmStatic
set "CHECKS=NpmGlobal,NpmCache"
call :Ja NpmInfo
if not errorlevel 1 goto NpmInfoShown
echo This mode statically inspects common npm global and npm cache metadata paths.
echo It does not execute npm root -g or npm cache ls.
echo Cache findings are weak context unless paired with installed package or executable findings.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: npm global/cache static paths
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
:NpmInfoShown
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for npm global/cache static checks.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ScanMajor
set "CHECKS=MajorRecommended"
call :Ja MajorInfo
if not errorlevel 1 goto MajorInfoShown
echo This mode scans common developer folders plus user profile IDE and AI-agent metadata.
echo It also inspects static npm global metadata and bounded Program Files/PATH/version-manager Node.js file metadata.
echo It does not scan the whole C: drive and does not read endpoint telemetry.
echo Known credential files are inventory-only and are not read. Other configuration text is statically read; secret-like report evidence is redacted.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: Major PC locations
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
:MajorInfoShown
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for Major PC locations scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -MajorLocations ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ScanUserProfile
set "CHECKS=Recommended"
call :Ja UserProfileInfo
if not errorlevel 1 goto UserProfileInfoShown
echo This mode scans your real user profile metadata and credential-file inventory.
echo It also inspects bounded Program Files/PATH/version-manager Node.js file metadata.
echo Known credential files are inventory-only and are not read. Other configuration text is statically read; secret-like report evidence is redacted.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: "%USERPROFILE%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
:UserProfileInfoShown
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for user profile scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -UserProfile ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ScanFull
set "CHECKS=AllSafe"
if not defined TARGET (
  set "TARGET=%CD%"
)

call :ValidateTarget
if errorlevel 1 (
  set "LEAVE_CODE=4"
  goto Leave
)
call :PrepareTargetArg

call :Ja FullInfo
if not errorlevel 1 goto FullInfoShown
echo Comprehensive mode scans the target path, common developer locations, your real user profile, and endpoint telemetry.
echo It also performs static npm global/cache checks and bounded known-path/PATH Node.js metadata checks.
echo Endpoint telemetry may read DNS cache, event logs, startup entries, and scheduled task metadata.
echo This is not a full-disk scan. Deep dependency/build/cache recursion remains disabled.
echo Use the separate Deep mode on a trusted project when recursive dependency content is required.
echo Known credential files are inventory-only and are not read. Other configuration text is statically read; secret-like report evidence is redacted.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: "%TARGET%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
:FullInfoShown
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for full scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Path "%TARGET_ARG%" ^
  -MajorLocations ^
  -UserProfile ^
  -EndpointTelemetry ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:PromptHttp2Shell
call :Ja Http2ShellMenu AskAuditScope
if not errorlevel 1 goto Http2ShellMenuShown
echo.
echo HTTP2Shell / CVE-2026-111497 - offline metadata audit
echo 1. Choose a project or application folder
echo 2. Known PC application/runtime metadata - confirmation required
:Http2ShellMenuShown
set "H2S_MODE="
call :Ask H2S_MODE AskAuditScope "Audit scope [1]: "
if not defined H2S_MODE set "H2S_MODE=1"
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if(@('','1','2') -notcontains $env:H2S_MODE){exit 4}"
if errorlevel 1 (
  call :Say BadTraversal "Unsupported audit scope. Enter 1 or 2."
  goto PromptHttp2Shell
)
if "%H2S_MODE%"=="2" goto ScanHttp2ShellHost
call :PromptFolder AskAuditFolder "Folder to audit: "
if errorlevel 1 goto CancelLeave
goto ScanHttp2Shell

:ScanHttp2Shell
set "CHECKS=Http2Shell,ScannerSelf"
if not defined TARGET set "TARGET=%CD%"
goto RunPath

:ScanHttp2ShellHost
set "CHECKS=Http2Shell,ScannerSelf"
if defined TARGET (
  echo ERROR: http2shellpc accepts no target argument; use http2shell for a folder.
  set "LEAVE_CODE=4"
  goto Leave
)
call :Ja Http2ShellHostInfo
if not errorlevel 1 goto Http2ShellHostInfoShown
echo.
echo HTTP2Shell inspects bounded known PC application and runtime metadata.
echo Scope: Program Files Node/Git/curl/.NET/Chrome/Edge/WebView2, local PATH directories,
echo profile Bun/CLI locations, Claude-Data, selected Claude/Codex editor extensions,
echo Anaconda/Miniconda metadata, and common local editor/Claude installations.
echo Packaged WindowsApps, arbitrary environments, archives and embedded decoders need explicit folder/vendor review.
echo It does not inspect processes, loaded DLLs, registry, event logs or credential contents.
echo Binaries, package scripts, Brotli streams and fonts are never executed or decompressed.
echo Version metadata cannot establish input reachability or completed remediation.
echo Scanner path: "%SCRIPT%"
echo Target path: bounded known PC application/runtime metadata
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
:Http2ShellHostInfoShown
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for HTTP2Shell PC metadata audit.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
call :Ask CONFIRM AskConfirm "Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Http2ShellHost ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0" %DETAIL_ARG%
goto Finish

:ValidateTarget
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if([string]::IsNullOrWhiteSpace($env:TARGET) -or $env:TARGET.IndexOf([char]34) -ge 0){exit 4}"
set "VALIDATION_EXIT=%ERRORLEVEL%"
if not "%VALIDATION_EXIT%"=="0" echo ERROR: Target path is empty or contains an invalid quote character.
exit /b %VALIDATION_EXIT%

:PrepareTargetArg
rem powershell.exe reads a backslash before a closing quote as an escaped quote.
rem Append "." to a trailing backslash so "C:\project\" and "C:\" reach the
rem scanner unchanged after path resolution.
set "TARGET_ARG=%TARGET%"
if "%TARGET_ARG:~-1%"=="\" set "TARGET_ARG=%TARGET_ARG%."
exit /b 0

:PromptFolder
rem Ask for a folder or file path. Arguments: Japanese text name, English prompt.
rem Windows paths cannot contain double quotes, so quotes added by "Copy as path" or drag and drop are removed.
rem Exit code 1 means cancelled with empty input.
set "TARGET="
call :Ask TARGET %1 "%~2"
if not defined TARGET exit /b 1
set "TARGET=%TARGET:"=%"
if not defined TARGET exit /b 1
if exist "%TARGET%" exit /b 0
call :Ja PathNotFound
if not errorlevel 1 goto PromptFolder
echo Path not found: "%TARGET%"
echo Check the path and try again, or press Enter to cancel.
goto PromptFolder

:UseCurrentFolder
rem Menu choices that use the current folder ask for a project folder instead
rem when the current folder is this checker's own folder.
set "TARGET=%CD%"
if not defined MENU_RUN exit /b 0
if not defined CWD_IS_CHECKER exit /b 0
call :Ja OwnFolder AskProjectFolder
if not errorlevel 1 goto OwnFolderShown
echo.
echo The current folder is this checker's own folder:
echo   "%CD%"
echo Scanning it would only check the checker itself. Enter your project folder.
:OwnFolderShown
call :PromptFolder AskProjectFolder "Project folder to scan (Enter to cancel): "
exit /b %ERRORLEVEL%

:Finish
set "EXITCODE=%ERRORLEVEL%"
rem The standard display already explains exit codes 0 to 2 in its result.
if defined DETAIL_ARG goto FinishDetail
if "%EXITCODE%"=="0" goto FinishPause
if "%EXITCODE%"=="1" goto FinishPause
if "%EXITCODE%"=="2" goto FinishPause
if "%EXITCODE%"=="4" (call :Ja FinishInvalid) else (call :Ja FinishError)
if not errorlevel 1 goto FinishPause
:FinishDetail
echo.
echo Scan process returned exit code %EXITCODE%.
if "%EXITCODE%"=="0" echo No WARN/CAUTION/DANGER findings; also verify Completion.
if "%EXITCODE%"=="1" echo Review WARN/CAUTION findings and any coverage limitations.
if "%EXITCODE%"=="2" echo Review DANGER findings first; this is not automatic proof of infection.
if "%EXITCODE%"=="3" echo Scanner or report failure; do not use this as a completed result.
if "%EXITCODE%"=="4" echo Invalid input or declined confirmation.
echo Severity and execution completion are separate; counts are findings, not infections.
echo Reports are under: "%REPORTS%"
echo.
:FinishPause
if not defined NO_PAUSE call :Pause
exit /b %EXITCODE%

:CancelLeave
call :Say Cancelled "Cancelled."
set "LEAVE_CODE=0"
goto Leave

:Leave
rem Interactive runs wait before closing so a double-clicked window keeps the message.
if not defined NO_PAUSE (
  echo.
  call :Pause
)
exit /b %LEAVE_CODE%

:Ja
rem Print one Japanese text block by name. Exit code 1 means it was not shown and
rem the caller prints its English text instead. An optional second name is the
rem prompt that follows; both are printed by one PowerShell start, and the next
rem :Ask then only reads the answer. Piped menu input must not reach PowerShell.
if not defined UI_JA exit /b 1
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT%" -LauncherText "%~1,%~2" <nul
if not "%ERRORLEVEL%"=="0" exit /b 1
if not "%~2"=="" set "PROMPT_SHOWN=1"
exit /b 0

:Say
rem Arguments: Japanese text name, English text.
call :Ja %1
if errorlevel 1 echo %~2
exit /b 0

:Ask
rem Arguments: variable name, Japanese prompt name, English prompt. The Japanese
rem question is a line of its own; cmd.exe always prints the input field itself, so
rem an answer cannot arrive while PowerShell is still closing.
if defined PROMPT_SHOWN goto AskRead
call :Ja %2
if errorlevel 1 goto AskEnglish
:AskRead
set "PROMPT_SHOWN="
set /p "%~1=> "
exit /b 0
:AskEnglish
set /p "%~1=%~3"
exit /b 0

:Pause
call :Ja Pause
if errorlevel 1 (pause) else (pause >nul)
exit /b 0
