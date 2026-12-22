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
set "CHECKS=Recommended"
set "NO_PAUSE="
set "MENU_RUN="
set "LEAVE_CODE=0"

if not exist "%POWERSHELL_EXE%" (
  echo ERROR: Windows PowerShell 5.1 was not found at the expected system path.
  exit /b 3
)

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('help','/?','-h','--help','current','path','deep','packages','ai','cicd','npmstatic','major','userprofile','full','http2shell','http2shellpc','--no-pause'); if((-not [string]::IsNullOrEmpty($env:MODE) -and $allowed -inotcontains $env:MODE) -or (-not [string]::IsNullOrEmpty($env:ARG3) -and $env:ARG3 -ine '--no-pause') -or (-not [string]::IsNullOrEmpty($env:ARG4)) -or (-not [string]::IsNullOrEmpty($env:TARGET) -and $env:TARGET.IndexOf([char]34) -ge 0)){exit 4}"
if errorlevel 1 (
  echo ERROR: Unsupported mode, extra argument, or quoted target path.
  exit /b 4
)

if /I "%MODE%"=="--no-pause" (
  set "NO_PAUSE=1"
  set "MODE="
)
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:TARGET -ieq '--no-pause'){exit 0}else{exit 1}"
if not errorlevel 1 (
  set "NO_PAUSE=1"
  set "TARGET="
)
if /I "%ARG3%"=="--no-pause" (
  set "NO_PAUSE=1"
)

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
set "MODE="
set /p "MODE=Select mode: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('0','1','2','3','4','5','6','7','8','9','10','11'); if($allowed -notcontains $env:MODE){exit 4}"
if errorlevel 1 (
  echo Unknown selection.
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
exit /b 0

:PromptPath
call :PromptFolder "Path to scan: "
if errorlevel 1 goto CancelLeave
:PromptTraversal
echo.
echo 1. Recommended traversal
echo 2. Deep traversal ^(dependencies, build, and cache; higher load^)
set "TRAVERSAL="
set /p "TRAVERSAL=Traversal mode [1]: "
rem Empty input keeps the variable undefined; use the default shown in brackets.
if not defined TRAVERSAL set "TRAVERSAL=1"
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if(@('','1','2') -notcontains $env:TRAVERSAL){exit 4}"
if errorlevel 1 (
  echo Unsupported traversal selection. Enter 1 or 2.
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
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: "%TARGET%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Path "%TARGET_ARG%" ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0"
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
echo.
echo Deep traversal enters dependency, build, and cache directories that a recommended scan skips.
echo It remains read-only and does not add npm global/cache, user profile, or endpoint telemetry.
echo Scanner path: "%SCRIPT%"
echo Target path: "%TARGET%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo MaxFiles: 200000
echo.
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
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
  -LauncherPath "%~f0"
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
echo.
echo Available checks:
echo   Packages,LifecycleScripts,NodeRuntime,InvisibleUnicode,CiCd,AiMcp,IdeExtensions,HooksAndTasks,SecretsInventory,ScannerSelf
echo Host-scoped npm checks are available only through confirmed modes 6, 7, and 9.
echo Example:
echo   Packages,AiMcp,CiCd
echo.
set "CHECKS="
set /p "CHECKS=Checks to run: "
if not defined CHECKS goto CancelLeave
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "$allowed=@('Packages','LifecycleScripts','NodeRuntime','InvisibleUnicode','CiCd','AiMcp','IdeExtensions','HooksAndTasks','SecretsInventory','ScannerSelf','Recommended'); foreach($item in @($env:CHECKS -split ',')){if($allowed -notcontains $item.Trim()){exit 4}}"
if errorlevel 1 (
  echo Unsupported or unsafe check list. Use names from the list above, separated by commas.
  goto PromptCustomChecks
)
call :UseCurrentFolder
if errorlevel 1 goto CancelLeave
goto RunPath

:ScanNpmStatic
set "CHECKS=NpmGlobal,NpmCache"
echo This mode statically inspects common npm global and npm cache metadata paths.
echo It does not execute npm root -g or npm cache ls.
echo Cache findings are weak context unless paired with installed package or executable findings.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: npm global/cache static paths
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for npm global/cache static checks.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0"
goto Finish

:ScanMajor
set "CHECKS=MajorRecommended"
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
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for Major PC locations scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -MajorLocations ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0"
goto Finish

:ScanUserProfile
set "CHECKS=Recommended"
echo This mode scans your real user profile metadata and credential-file inventory.
echo It also inspects bounded Program Files/PATH/version-manager Node.js file metadata.
echo Known credential files are inventory-only and are not read. Other configuration text is statically read; secret-like report evidence is redacted.
echo.
echo Scanner path: "%SCRIPT%"
echo Target path: "%USERPROFILE%"
echo Report dir: "%REPORTS%"
echo Checks: "%CHECKS%"
echo.
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for user profile scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave

"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -UserProfile ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0"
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
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for full scan.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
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
  -LauncherPath "%~f0"
goto Finish

:PromptHttp2Shell
echo.
echo HTTP2Shell / CVE-2026-111497 - offline metadata audit
echo 1. Choose a project or application folder
echo 2. Known PC application/runtime metadata - confirmation required
set "H2S_MODE="
set /p "H2S_MODE=Audit scope [1]: "
if not defined H2S_MODE set "H2S_MODE=1"
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if(@('','1','2') -notcontains $env:H2S_MODE){exit 4}"
if errorlevel 1 (
  echo Unsupported audit scope. Enter 1 or 2.
  goto PromptHttp2Shell
)
if "%H2S_MODE%"=="2" goto ScanHttp2ShellHost
call :PromptFolder "Folder to audit: "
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
if defined NO_PAUSE (
  echo Non-interactive execution is not allowed for HTTP2Shell PC metadata audit.
  set "LEAVE_CODE=4"
  goto Leave
)
set "CONFIRM="
set /p "CONFIRM=Type YES to continue: "
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -Command "if($env:CONFIRM -ieq 'YES'){exit 0}else{exit 1}"
if errorlevel 1 goto CancelLeave
"%POWERSHELL_EXE%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SCRIPT%" ^
  -Http2ShellHost ^
  -Checks "%CHECKS%" ^
  -ReportDir "%REPORTS%" ^
  -LauncherPath "%~f0"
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
rem Ask for a folder or file path; the first argument is the prompt. Windows paths cannot contain
rem double quotes, so quotes added by "Copy as path" or drag and drop are removed.
rem Exit code 1 means cancelled with empty input.
set "TARGET="
set /p "TARGET=%~1"
if not defined TARGET exit /b 1
set "TARGET=%TARGET:"=%"
if not defined TARGET exit /b 1
if exist "%TARGET%" exit /b 0
echo Path not found: "%TARGET%"
echo Check the path and try again, or press Enter to cancel.
goto PromptFolder

:UseCurrentFolder
rem Menu choices that use the current folder ask for a project folder instead
rem when the current folder is this checker's own folder.
set "TARGET=%CD%"
if not defined MENU_RUN exit /b 0
if not defined CWD_IS_CHECKER exit /b 0
echo.
echo The current folder is this checker's own folder:
echo   "%CD%"
echo Scanning it would only check the checker itself. Enter your project folder.
call :PromptFolder "Project folder to scan (Enter to cancel): "
exit /b %ERRORLEVEL%

:Finish
set "EXITCODE=%ERRORLEVEL%"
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
if not defined NO_PAUSE pause
exit /b %EXITCODE%

:CancelLeave
echo Cancelled.
set "LEAVE_CODE=0"
goto Leave

:Leave
rem Interactive runs wait before closing so a double-clicked window keeps the message.
if not defined NO_PAUSE (
  echo.
  pause
)
exit /b %LEAVE_CODE%
