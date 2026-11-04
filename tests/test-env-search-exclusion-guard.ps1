# Tests for hooks\env-search-exclusion-guard.ps1.
#
# Four properties of the hook matter, and each has its own section here because an exit code alone
# cannot tell them apart:
#
#   (1) SCOPE. A DIRECTORY-scoped content search skips .env and .env.*. A search that NAMES the file, or
#       already decided about env in its glob or its command text, is left untouched.
#   (2) THE ANNOUNCEMENT. Every narrowing states how many env files were skipped and which.
#   (3) THE RESULT-SCOPE CLAUSE. "No matches" after an exclusion is a different claim from "no matches".
#   (4) IT NEVER BLOCKS. Section Z asserts, over EVERY probe in this suite, that the exit code was 0 and
#       stderr was empty. Mutant M-D turns one return into a block, and that must be visible.
#
# Discipline, because a control that only looks at the expected outcome proves nothing:
#   - stdout and stderr are captured to SEPARATE files, and the exit code is read off the process object.
#   - stdin is fed from a UTF-8 file with no byte order mark, so the parent's encoding never touches it.
#   - every negative (a case that must be silent) is paired with a CONTROL differing in one property that
#     must speak. A hook that crashed on startup is silent on everything.
#   - the mutants are built from the hook under test, each is asserted APPLIED and asserted to have RUN,
#     because a mutant that dies produces no output and "nothing happened" reads as a perfect result.
#
# Every value written into a test env file is invented, and those files live in a temp folder for the
# length of the run.
#
# Prints PASS:, FAIL: or SKIP: per case, then one line of counts. Exit 0 only when no case failed and the
# total equals $EXPECTED. A case that throws counts as a failure, and a case that never ran breaks the
# total. Section X needs GNU grep and ripgrep. A missing tool prints SKIP in words and is not a pass.

$ErrorActionPreference = 'Stop'
$EXPECTED = 87

$HookPath = Join-Path $PSScriptRoot '..\hooks\env-search-exclusion-guard.ps1'
$HookPath = [System.IO.Path]::GetFullPath($HookPath)

$script:pass = 0
$script:fail = 0
$script:skip = 0
$script:failed = @()
$script:allExits = @()      # every probe's exit code, for section Z
$script:allStderr = @()     # every probe's stderr, for section Z

trap {
    $script:fail++
    Write-Output ('FAIL: a case threw: ' + $_.Exception.Message)
    continue
}
function Score($name, $ok, $detail) {
    if ($ok) { $script:pass++; Write-Output "PASS: $name" }
    else { $script:fail++; $script:failed += $name; Write-Output "FAIL: $name  --  $detail" }
}
function Skip($name, $why) { $script:skip++; Write-Output "SKIP: $name  --  $why" }

# ---- workspace, built in-process ----
$ws = Join-Path $env:TEMP ("envsearch-" + [guid]::NewGuid().ToString('N').Substring(0, 10))
$repo = Join-Path $ws 'repo'
$clean = Join-Path $ws 'clean'
$many = Join-Path $ws 'many'
New-Item -ItemType Directory -Force -Path (Join-Path $repo 'sub') | Out-Null
New-Item -ItemType Directory -Force -Path $clean | Out-Null
New-Item -ItemType Directory -Force -Path $many | Out-Null

$fake = 'FAKE-VALUE-NOT-A-REAL-KEY-'
[System.IO.File]::WriteAllText((Join-Path $repo '.env'),            "DEMO_API_KEY=${fake}0000`n")
[System.IO.File]::WriteAllText((Join-Path $repo '.env.local'),      "DEMO_API_KEY=${fake}0001`n")
[System.IO.File]::WriteAllText((Join-Path $repo '.env.production'), "DEMO_API_KEY=${fake}0002`n")
[System.IO.File]::WriteAllText((Join-Path $repo '.env.example'),    "DEMO_API_KEY=placeholder`n")
[System.IO.File]::WriteAllText((Join-Path $repo 'sub\.env'),        "DEMO_API_KEY=${fake}0003`n")
[System.IO.File]::WriteAllText((Join-Path $repo 'app.py'),          "KEY = os.environ['DEMO_API_KEY']`n")
[System.IO.File]::WriteAllText((Join-Path $repo 'README.md'),       "DEMO_API_KEY is read from the environment.`n")
# a near miss that must NOT be counted as env class
[System.IO.File]::WriteAllText((Join-Path $repo '.envrc'),          "DEMO_API_KEY note`n")
# a tree with no env files at all, for the paired silence control
[System.IO.File]::WriteAllText((Join-Path $clean 'a.md'),           "DEMO_API_KEY is read from the environment.`n")
[System.IO.File]::WriteAllText((Join-Path $clean 'b.py'),           "KEY = os.environ['DEMO_API_KEY']`n")
# a tree with more env files than the announcement will name
1..30 | ForEach-Object { [System.IO.File]::WriteAllText((Join-Path $many ".env.$_"), "DEMO_API_KEY=${fake}$_`n") }

$ENV_FILE_COUNT = 5   # .env, .env.local, .env.production, .env.example, sub\.env  (.envrc is NOT one)

function Invoke-Probe {
    param($Payload, [string]$Hook = $HookPath, [string]$RawText)
    $tmp = [System.IO.Path]::GetTempPath()
    $g = [guid]::NewGuid().ToString('N')
    $inF = Join-Path $tmp "ese-in-$g.json"
    $outF = Join-Path $tmp "ese-out-$g.txt"
    $errF = Join-Path $tmp "ese-err-$g.txt"
    if ($PSBoundParameters.ContainsKey('RawText')) { $text = $RawText }
    else { $text = ($Payload | ConvertTo-Json -Compress -Depth 8) }
    [System.IO.File]::WriteAllText($inF, $text, (New-Object System.Text.UTF8Encoding($false)))
    $p = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Hook`"") `
        -RedirectStandardInput $inF -RedirectStandardOutput $outF -RedirectStandardError $errF `
        -NoNewWindow -Wait -PassThru
    $so = ''; $se = ''
    if (Test-Path -LiteralPath $outF) { $so = [System.IO.File]::ReadAllText($outF) }
    if (Test-Path -LiteralPath $errF) { $se = [System.IO.File]::ReadAllText($errF) }
    foreach ($f in @($inF, $outF, $errF)) { if (Test-Path -LiteralPath $f) { [System.IO.File]::Delete($f) } }
    $script:allExits += [int]$p.ExitCode
    $script:allStderr += $se.Trim()
    $obj = $null
    if ($so.Trim()) { try { $obj = $so.Trim() | ConvertFrom-Json } catch { $obj = $null } }
    return [PSCustomObject]@{ Exit = [int]$p.ExitCode; Stdout = $so.Trim(); Stderr = $se.Trim(); Json = $obj }
}

function New-GrepPayload([string]$path, [string]$glob, [string]$cwd, [string]$pattern = 'DEMO_API_KEY') {
    $ti = @{ pattern = $pattern; output_mode = 'content' }
    if ($path) { $ti['path'] = $path }
    if ($glob) { $ti['glob'] = $glob }
    $c = $cwd; if (-not $c) { $c = $repo }
    return @{ tool_name = 'Grep'; cwd = $c; tool_input = $ti }
}
function New-ShellPayload([string]$tool, [string]$command, [string]$cwd) {
    $c = $cwd; if (-not $c) { $c = $repo }
    return @{ tool_name = $tool; cwd = $c; tool_input = @{ command = $command; description = 'probe' } }
}

# A REWRITE and a WARNING are different verdicts, and asserting the wrong one would let a silent revert
# still look green, so each has its own test.
function Test-IsSilent($r) { return ($r.Exit -eq 0 -and -not $r.Stdout -and -not $r.Stderr) }
function Test-IsWarning($r) {
    if ($r.Exit -ne 0 -or -not $r.Json) { return $false }
    $h = $r.Json.hookSpecificOutput
    if (-not $h) { return $false }
    if ($h.PSObject.Properties['updatedInput']) { return $false }
    return ([bool]$h.additionalContext -and [bool]$r.Json.systemMessage)
}
function Test-IsRewrite($r) {
    if ($r.Exit -ne 0 -or -not $r.Json) { return $false }
    $h = $r.Json.hookSpecificOutput
    if (-not $h) { return $false }
    if (-not $h.PSObject.Properties['updatedInput']) { return $false }
    return [bool]$h.additionalContext
}
function Get-Ctx($r) { if ($r.Json -and $r.Json.hookSpecificOutput) { return [string]$r.Json.hookSpecificOutput.additionalContext } return '' }
function Get-Upd($r) { if ($r.Json -and $r.Json.hookSpecificOutput) { return $r.Json.hookSpecificOutput.updatedInput } return $null }

Write-Output ('interpreter: ' + (Get-Process -Id $PID).Path + ' ' + $PSVersionTable.PSVersion)
Write-Output "hook: $HookPath"
Write-Output ''

# ================================================================================================
# SECTION P: preconditions. Every later assertion rests on these, so they are cases, not comments.
# ================================================================================================
Score 'P1 workspace repo tree built' (Test-Path (Join-Path $repo '.env')) 'repo\.env missing'
Score 'P2 nested env file built' (Test-Path (Join-Path $repo 'sub\.env')) 'repo\sub\.env missing'
Score 'P3 near-miss .envrc built' (Test-Path (Join-Path $repo '.envrc')) 'repo\.envrc missing'
Score 'P4 clean tree has no env file' (@(Get-ChildItem -LiteralPath $clean -Force -File | Where-Object { $_.Name -eq '.env' -or $_.Name -like '.env.*' }).Count -eq 0) 'clean tree is not clean'

# ================================================================================================
# SECTION A: Grep tool, DIRECTORY scope. The exclusion is applied and announced.
# ================================================================================================
$a1 = Invoke-Probe (New-GrepPayload $repo '' $repo)
Score 'A1 grep over a directory is rewritten' (Test-IsRewrite $a1) "shape wrong: exit=$($a1.Exit) out=$($a1.Stdout)"
$a1g = ''
if (Test-IsRewrite $a1) { $a1g = [string](Get-Upd $a1).glob }
Score 'A2 the exclusion globs are present' ($a1g -match '!\.env' -and $a1g -match '!\.env\.\*') "glob=[$a1g]"
Score 'A3 every other input field survives the rewrite' (
    (Test-IsRewrite $a1) -and
    ([string](Get-Upd $a1).pattern) -eq 'DEMO_API_KEY' -and
    ([string](Get-Upd $a1).output_mode) -eq 'content' -and
    ([string](Get-Upd $a1).path) -eq $repo
) 'a field was dropped or altered by the rewrite'
$a1c = Get-Ctx $a1
Score 'A4 the announcement states the COUNT' ($a1c -match "Skipped $ENV_FILE_COUNT file") "ctx=[$a1c]"
Score 'A5 the announcement NAMES the skipped files' ($a1c -match '\.env\.local' -and $a1c -match '\.env\.production' -and $a1c -match 'sub') "ctx=[$a1c]"
Score 'A6 the near-miss .envrc is NOT counted' ($a1c -notmatch '\.envrc') "ctx=[$a1c]"
Score 'A7 the announcement says how to search an env file anyway' ($a1c -match "(?i)path' parameter|naming it in the command") "ctx=[$a1c]"

# glob composition: a glob the searcher supplied must survive alongside the exclusion
$a8 = Invoke-Probe (New-GrepPayload $repo '*.md' $repo)
$a8g = ''
if (Test-IsRewrite $a8) { $a8g = [string](Get-Upd $a8).glob }
Score 'A8 a searcher-supplied glob is preserved, not replaced' ($a8g -match '\*\.md' -and $a8g -match '!\.env') "glob=[$a8g]"

# no path parameter at all: the session cwd is the root
$a9 = Invoke-Probe (New-GrepPayload '' '' $repo)
Score 'A9 a Grep with no path falls back to the session cwd' (Test-IsRewrite $a9) "shape wrong: exit=$($a9.Exit) out=$($a9.Stdout)"

# a subdirectory root: the count is scoped to that root, not to the whole tree
$a10 = Invoke-Probe (New-GrepPayload (Join-Path $repo 'sub') '' $repo)
$a10c = Get-Ctx $a10
Score 'A10 the count is scoped to the search root' ((Test-IsRewrite $a10) -and $a10c -match 'Skipped 1 file') "ctx=[$a10c]"

# ================================================================================================
# SECTION O: the documented output shape, read from the hooks reference on 2026-11-04.
# ================================================================================================
Score 'O1 a rewrite prints exactly one JSON object and nothing else' ($a1.Stdout.StartsWith('{') -and $a1.Stdout.EndsWith('}') -and $null -ne $a1.Json) "out=[$($a1.Stdout)]"
Score 'O2 hookEventName is PreToolUse' ($a1.Json.hookSpecificOutput.hookEventName -eq 'PreToolUse') 'wrong or missing'
Score 'O3 a rewrite sends NO permissionDecision (this hook is not a permission system)' (-not $a1.Json.hookSpecificOutput.PSObject.Properties['permissionDecision']) 'a decision was sent'
Score 'O4 a rewrite does not bother the user with systemMessage' (-not $a1.Json.PSObject.Properties['systemMessage']) 'systemMessage was sent on a routine rewrite'
Score 'O5 additionalContext reads as a statement, not a system command' ($a1c -notmatch '(?i)\b(you must|important:|system:)') "ctx=[$a1c]"

# More env files than the name list holds: the text stays far under the documented 10,000-character cap.
$o6 = Invoke-Probe (New-GrepPayload $many '' $many)
$o6c = Get-Ctx $o6
Score 'O6 a long list is cut and says how many more' ($o6c -match 'Skipped 30 file' -and $o6c -match 'and 18 more') "ctx=[$o6c]"
Score 'O7 additionalContext stays under the 10,000-character cap' ($o6c.Length -gt 0 -and $o6c.Length -lt 10000) "length=$($o6c.Length)"

# Non-ASCII text survives the round trip: the rewrite sends the searcher's own pattern back. The character
# is built at run time. A byte-level stdin read and an ASCII stdout are what make this work.
$eAcute = [string][char]0x00E9
$pat = 'caf' + $eAcute
$o8 = Invoke-Probe (New-GrepPayload $repo '' $repo $pat)
Score 'O8 a non-ASCII pattern survives the rewrite unchanged' ((Test-IsRewrite $o8) -and ([string](Get-Upd $o8).pattern) -ceq $pat) "out=[$($o8.Stdout)]"
Score 'O9 stdout is pure ASCII, whatever the input held' (-not ($o8.Stdout -match '[^\x00-\x7F]')) 'a non-ASCII character reached stdout'

# ================================================================================================
# SECTION N: the result-scope clause. Mutant M-B proves this bites.
# ================================================================================================
Score 'N1 a rewritten Grep carries the result-scope clause' ($a1c -match 'Result scope:') "ctx=[$a1c]"
Score 'N2 the clause states the narrowed claim explicitly' ($a1c -match "no matches outside the $ENV_FILE_COUNT excluded env file") "ctx=[$a1c]"
Score 'N3 the clause says it is not a whole-tree no-matches' ($a1c -match 'does not mean no matches in the whole tree') "ctx=[$a1c]"

# ================================================================================================
# SECTION B: NEGATIVES, each PAIRED with a control that speaks on the same hook.
# ================================================================================================
$b1 = Invoke-Probe (New-GrepPayload (Join-Path $repo '.env') '' $repo)
Score 'B1 naming the .env file leaves the search untouched' (Test-IsSilent $b1) "expected silence, got exit=$($b1.Exit) out=$($b1.Stdout)"
Score 'B1c CONTROL: the same hook speaks for the parent directory' (Test-IsRewrite $a1) 'the control did not speak, so B1 proves nothing'

$b2 = Invoke-Probe (New-GrepPayload (Join-Path $repo '.env.local') '' $repo)
Score 'B2 naming .env.local leaves the search untouched' (Test-IsSilent $b2) "expected silence, got exit=$($b2.Exit)"

$b3 = Invoke-Probe (New-GrepPayload (Join-Path $repo 'README.md') '' $repo)
Score 'B3 naming any single file leaves the search untouched' (Test-IsSilent $b3) "expected silence, got exit=$($b3.Exit)"

$b4 = Invoke-Probe (New-GrepPayload $repo '!.env' $repo)
Score 'B4 a glob that already decided about env is untouched' (Test-IsSilent $b4) "expected silence, got exit=$($b4.Exit) out=$($b4.Stdout)"
$b4c = Invoke-Probe (New-GrepPayload $repo '*.md' $repo)
Score 'B4c CONTROL: a glob with no env token IS rewritten' (Test-IsRewrite $b4c) 'the control did not speak, so B4 proves nothing'

$b5 = Invoke-Probe (New-GrepPayload $clean '' $clean)
Score 'B5 a tree with no env files is untouched and silent' (Test-IsSilent $b5) "expected silence, got exit=$($b5.Exit) out=$($b5.Stdout)"
Score 'B5c CONTROL: the same call shape over the env tree speaks' (Test-IsRewrite $a1) 'the control did not speak, so B5 proves nothing'

$b6 = Invoke-Probe (New-GrepPayload (Join-Path $ws 'does-not-exist') '' $repo)
Score 'B6 a path that does not exist is left alone' (Test-IsSilent $b6) "expected silence, got exit=$($b6.Exit)"

$b7 = Invoke-Probe @{ tool_name = 'Read'; cwd = $repo; tool_input = @{ file_path = (Join-Path $repo '.env') } }
Score 'B7 a non-search tool is out of scope' (Test-IsSilent $b7) "expected silence, got exit=$($b7.Exit)"

# ================================================================================================
# SECTION C: Bash. The recursive shapes are rewritten, the deliberate ones are not.
# ================================================================================================
$c1 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn DEMO_API_KEY `"$repo`"" $repo)
Score 'C1 a recursive bash grep is rewritten' (Test-IsRewrite $c1) "shape wrong: exit=$($c1.Exit) out=$($c1.Stdout)"
$c1cmd = ''
if (Test-IsRewrite $c1) { $c1cmd = [string](Get-Upd $c1).command }
Score 'C2 the grep exclusion flags are inserted after the command word' ($c1cmd -match "^grep --exclude='\.env' --exclude='\.env\.\*' -rn ") "cmd=[$c1cmd]"
Score 'C3 the rest of the command survives verbatim' ($c1cmd -match 'DEMO_API_KEY' -and $c1cmd -match [regex]::Escape($repo)) "cmd=[$c1cmd]"
Score 'C4 other tool_input fields survive the command rewrite' ((Test-IsRewrite $c1) -and ([string](Get-Upd $c1).description) -eq 'probe') 'description was dropped'
Score 'C5 the bash rewrite carries the result-scope clause' ((Get-Ctx $c1) -match 'Result scope:') "ctx=[$(Get-Ctx $c1)]"

$c6 = Invoke-Probe (New-ShellPayload 'Bash' "rg DEMO_API_KEY `"$repo`"" $repo)
$c6cmd = ''
if (Test-IsRewrite $c6) { $c6cmd = [string](Get-Upd $c6).command }
Score 'C6 an rg search is rewritten with rg glob syntax' ($c6cmd -match "^rg --glob '!\.env' --glob '!\.env\.\*' ") "cmd=[$c6cmd]"

$c7 = Invoke-Probe (New-ShellPayload 'Bash' "grep -n DEMO_API_KEY `"$repo\README.md`"" $repo)
Score 'C7 a NON-recursive grep names its files and is untouched' (Test-IsSilent $c7) "expected silence, got exit=$($c7.Exit) out=$($c7.Stdout)"
Score 'C7c CONTROL: adding -r to the same command makes it speak' (Test-IsRewrite $c1) 'the control did not speak, so C7 proves nothing'

$c8 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn DEMO_API_KEY `"$repo\.env`"" $repo)
Score 'C8 a command that already names .env is untouched' (Test-IsSilent $c8) "expected silence, got exit=$($c8.Exit) out=$($c8.Stdout)"

$c9 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn --exclude='.env' DEMO_API_KEY `"$repo`"" $repo)
Score 'C9 a command that already excludes env is untouched' (Test-IsSilent $c9) "expected silence, got exit=$($c9.Exit)"

$c10 = Invoke-Probe (New-ShellPayload 'Bash' "ls -la `"$repo`"" $repo)
Score 'C10 an ordinary bash command is silent' (Test-IsSilent $c10) "expected silence, got exit=$($c10.Exit) out=$($c10.Stdout)"

$c11 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn DEMO_API_KEY `"$clean`"" $clean)
Score 'C11 a recursive grep over a tree with no env files is silent' (Test-IsSilent $c11) "expected silence, got exit=$($c11.Exit)"

# ================================================================================================
# SECTION D: a command this hook cannot take apart with certainty is NEVER rewritten, and it is never
#            silent either. The user sees this one too.
# ================================================================================================
$d1 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn DEMO_API_KEY `"$repo`" | head -5" $repo)
Score 'D1 a piped search is warned about, never rewritten' (Test-IsWarning $d1) "shape wrong: exit=$($d1.Exit) out=$($d1.Stdout)"
$d1c = Get-Ctx $d1
Score 'D2 the warning says the files were IN SCOPE' ($d1c -match 'IN SCOPE') "ctx=[$d1c]"
Score 'D3 the warning says why it was not rewritten' ($d1c -match '(?i)pipe|redirect|substitution') "ctx=[$d1c]"
Score 'D4 the warning names the rotation risk' ($d1c -match '(?i)rotated') "ctx=[$d1c]"
Score 'D4b the warning does NOT claim a narrowed result' ($d1c -notmatch 'Result scope:') "an unmodified search must not carry the narrowed clause: ctx=[$d1c]"
$d1u = [string]$d1.Json.systemMessage
Score 'D4c the user message states the count and the risk' ($d1u -match "$ENV_FILE_COUNT env file" -and $d1u -match 'rotate') "msg=[$d1u]"

$d5 = Invoke-Probe (New-ShellPayload 'Bash' "grep -rn DEMO_API_KEY `"$repo`" > out.txt" $repo)
Score 'D5 a redirected search is warned about, never rewritten' (Test-IsWarning $d5) "shape wrong: exit=$($d5.Exit)"

$d6 = Invoke-Probe (New-ShellPayload 'PowerShell' "Select-String -Pattern DEMO_API_KEY -Path `"$repo\*`"" $repo)
Score 'D6 a PowerShell Select-String is warned about, never rewritten' (Test-IsWarning $d6) "shape wrong: exit=$($d6.Exit) out=$($d6.Stdout)"

$d7 = Invoke-Probe (New-ShellPayload 'PowerShell' "Get-ChildItem -Recurse `"$repo`"" $repo)
Score 'D7 an ordinary PowerShell command is silent' (Test-IsSilent $d7) "expected silence, got exit=$($d7.Exit)"

# ================================================================================================
# SECTION X: EXECUTION. The rewritten flags are run for real. This is the only section that proves the
#            rewrite does not BREAK the search.
# ================================================================================================
function Find-Tool([string]$name, [string[]]$fallbacks) {
    $c = Get-Command "$name.exe" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    foreach ($f in $fallbacks) { if (Test-Path -LiteralPath $f) { return $f } }
    return $null
}
function Invoke-Search([string]$exe, [string]$argLine) {
    $tmp = [System.IO.Path]::GetTempPath()
    $g = [guid]::NewGuid().ToString('N')
    $o = Join-Path $tmp "gx-$g.out"; $e = Join-Path $tmp "gx-$g.err"
    $p = Start-Process -FilePath $exe -ArgumentList $argLine -RedirectStandardOutput $o -RedirectStandardError $e -NoNewWindow -Wait -PassThru
    $so = ''; if (Test-Path -LiteralPath $o) { $so = [System.IO.File]::ReadAllText($o) }
    foreach ($f in @($o, $e)) { if (Test-Path -LiteralPath $f) { [System.IO.File]::Delete($f) } }
    $lines = @($so -split "`r?`n" | Where-Object { $_ })
    return [PSCustomObject]@{ Exit = [int]$p.ExitCode; Files = $lines }
}
$grepExe = Find-Tool 'grep' @("$env:ProgramFiles\Git\usr\bin\grep.exe")
if ($grepExe) {
    Write-Output "grep: $grepExe"
    $xCtrl = Invoke-Search $grepExe "-rl DEMO_API_KEY `"$repo`""
    Score 'X1 CONTROL: the unmodified search finds every file, env files included' ($xCtrl.Files.Count -eq 8) "expected 8 files, got $($xCtrl.Files.Count): $($xCtrl.Files -join ' ')"
    $xExcl = Invoke-Search $grepExe "-rl --exclude=.env --exclude=.env.* DEMO_API_KEY `"$repo`""
    Score 'X2 the rewritten search still returns the real matches' (
        ($xExcl.Files -join ' ') -match 'app\.py' -and ($xExcl.Files -join ' ') -match 'README\.md'
    ) "the exclusion broke the search: $($xExcl.Files -join ' ')"
    Score 'X3 the rewritten search returns NO env file' (
        (@($xExcl.Files | Where-Object { $_ -match '\.env($|\.)' }).Count) -eq 0
    ) "an env file survived the exclusion: $($xExcl.Files -join ' ')"
    Score 'X4 the exclusion is basename-based, so the nested env file goes too' (
        ($xExcl.Files -join ' ') -notmatch 'sub'
    ) "sub\.env survived: $($xExcl.Files -join ' ')"
    Score 'X5 the near-miss .envrc is NOT excluded' (($xExcl.Files -join ' ') -match '\.envrc') "the exclusion was too broad: $($xExcl.Files -join ' ')"
    Score 'X6 the rewritten search exits cleanly, it did not error' ($xExcl.Exit -eq 0) "grep exit=$($xExcl.Exit)"
} else {
    foreach ($n in 'X1', 'X2', 'X3', 'X4', 'X5', 'X6') { Skip "$n grep execution" 'GNU grep was not found, so the grep flags were not run' }
}

$rgExe = Find-Tool 'rg' @()
if ($rgExe) {
    Write-Output "rg: $rgExe"
    # --hidden, because ripgrep skips dot files by default and the control would prove nothing without it.
    $yCtrl = Invoke-Search $rgExe "--hidden -l DEMO_API_KEY `"$repo`""
    Score 'X7 CONTROL: rg --hidden finds every file, env files included' ($yCtrl.Files.Count -eq 8) "expected 8 files, got $($yCtrl.Files.Count): $($yCtrl.Files -join ' ')"
    $yExcl = Invoke-Search $rgExe "--glob !.env --glob !.env.* --hidden -l DEMO_API_KEY `"$repo`""
    Score 'X8 the rg globs leave the real matches and drop every env file' (
        ($yExcl.Files -join ' ') -match 'app\.py' -and
        (@($yExcl.Files | Where-Object { $_ -match '\.env($|\.)' }).Count) -eq 0
    ) "rg result: $($yExcl.Files -join ' ')"
} else {
    foreach ($n in 'X7', 'X8') { Skip "$n rg execution" 'ripgrep was not found, so the rg flags were not run' }
}

# ================================================================================================
# SECTION F: FAIL SAFE. Malformed payloads must pass, never block, never throw.
# ================================================================================================
$f1 = Invoke-Probe -RawText 'not json at all'
Score 'F1 garbage stdin passes' (Test-IsSilent $f1) "exit=$($f1.Exit) err=$($f1.Stderr)"
$f2 = Invoke-Probe -RawText ''
Score 'F2 empty stdin passes' (Test-IsSilent $f2) "exit=$($f2.Exit) err=$($f2.Stderr)"
$f3 = Invoke-Probe -RawText '{"tool_name":"Grep"}'
Score 'F3 a payload with no tool_input passes' (Test-IsSilent $f3) "exit=$($f3.Exit) err=$($f3.Stderr)"
$f4 = Invoke-Probe -RawText '{"tool_name":"Grep","tool_input":{"pattern":"x"}}'
Score 'F4 a Grep with no path and no cwd passes' (Test-IsSilent $f4) "exit=$($f4.Exit) err=$($f4.Stderr)"
$f5 = Invoke-Probe -RawText '{"tool_name":"Bash","tool_input":{}}'
Score 'F5 a Bash with no command passes' (Test-IsSilent $f5) "exit=$($f5.Exit) err=$($f5.Stderr)"
$f6 = Invoke-Probe -RawText '{"tool_name":"Grep","cwd":"Z:\\nope","tool_input":{"pattern":"x","path":"Z:\\nope"}}'
Score 'F6 an unreachable drive passes' (Test-IsSilent $f6) "exit=$($f6.Exit) err=$($f6.Stderr)"
$f7 = Invoke-Probe (New-GrepPayload $repo '' $repo 'a$b^c[')
Score 'F7 a pattern full of regex metacharacters is handled' (Test-IsRewrite $f7) "exit=$($f7.Exit) out=$($f7.Stdout)"

# ================================================================================================
# SECTION Z: it never blocks. Asserted over every probe above.
# ================================================================================================
$nonZero = @($script:allExits | Where-Object { $_ -ne 0 })
Score 'Z1 no probe in this suite ever produced a non-zero exit' ($nonZero.Count -eq 0) "$($nonZero.Count) of $($script:allExits.Count) probes exited non-zero: $($nonZero -join ',')"
$noisyErr = @($script:allStderr | Where-Object { $_ })
Score 'Z2 no probe in this suite ever wrote to stderr' ($noisyErr.Count -eq 0) "$($noisyErr.Count) probes wrote stderr: $($noisyErr | Select-Object -First 1)"
Score 'Z3 the suite actually exercised the hook' ($script:allExits.Count -ge 30) "only $($script:allExits.Count) probes ran, so Z1 and Z2 would be empty claims"

# ================================================================================================
# SECTION M: MUTATION CONTROLS. Four mutants built from the hook under test, each one property away.
# ================================================================================================
$mutDir = Join-Path $ws 'mut'
New-Item -ItemType Directory -Force -Path $mutDir | Out-Null
$live = [System.IO.File]::ReadAllText($HookPath)

function New-Mutant([string]$name, [string]$find, [string]$replace) {
    $path = Join-Path $mutDir "$name.ps1"
    if ($live.IndexOf($find, [System.StringComparison]::Ordinal) -lt 0) { return $null }   # exact-match refusal
    $text = $live.Replace($find, $replace)
    if ($text -eq $live) { return $null }
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

# A mutant that was not built has nothing to run. Its later cases must then FAIL, never pass on an
# empty result, so they all test $r first.
function Invoke-Mutant($payload, $mutant) {
    if (-not $mutant) { return $null }
    return (Invoke-Probe $payload $mutant)
}

# M-A: the exclusion globs emptied. Section A must go red.
$mA = New-Mutant 'mut-a-no-globs' "`$EXCL_GLOB = '!.env !.env.*'" "`$EXCL_GLOB = ''"
Score 'M-A1 mutant APPLIED (exclusion globs emptied)' ([bool]$mA) 'anchor not found in the hook'
$r = Invoke-Mutant (New-GrepPayload $repo '' $repo) $mA
Score 'M-A2 mutant RAN (non-empty output)' ($r -and [bool]$r.Stdout) "mutant produced nothing; exit=$($r.Exit) err=$($r.Stderr)"
$mg = ''
if ($r.Json -and $r.Json.hookSpecificOutput -and $r.Json.hookSpecificOutput.updatedInput) { $mg = [string]$r.Json.hookSpecificOutput.updatedInput.glob }
Score 'M-A3 assertion A2 FLIPS under the mutant' ($r -and -not ($mg -match '!\.env')) "A2 would still pass against a hook with no exclusion: glob=[$mg]"

# M-B: the result-scope clause renamed. Section N must go red.
$mB = New-Mutant 'mut-b-no-scope-clause' 'Result scope:' 'SOMETHING ELSE:'
Score 'M-B1 mutant APPLIED (result-scope clause removed)' ([bool]$mB) 'anchor not found in the hook'
$r = Invoke-Mutant (New-GrepPayload $repo '' $repo) $mB
Score 'M-B2 mutant RAN (non-empty output)' ($r -and [bool]$r.Stdout) "mutant produced nothing; exit=$($r.Exit) err=$($r.Stderr)"
Score 'M-B3 assertion N1 FLIPS under the mutant' ($r -and (Get-Ctx $r) -notmatch 'Result scope:') 'N1 would still pass against a hook that dropped the clause'

# M-C: the "the searcher already decided about env" skip removed. B4 must go red.
$mC = New-Mutant 'mut-c-ignores-searcher-intent' "if (`$glob -and `$glob -match '(?i)env') { return `$null }" "if (`$false) { return `$null }"
Score 'M-C1 mutant APPLIED (searcher-intent skip removed)' ([bool]$mC) 'anchor not found in the hook'
$r = Invoke-Mutant (New-GrepPayload $repo '!.env' $repo) $mC
Score 'M-C2 mutant RAN (non-empty output)' ($r -and [bool]$r.Stdout) "mutant produced nothing; exit=$($r.Exit) err=$($r.Stderr)"
Score 'M-C3 assertion B4 FLIPS under the mutant' ($r -and -not (Test-IsSilent $r)) 'B4 would still pass against a hook that ignores an explicit glob'

# M-D: the hook's last line turned into a block. Section Z must go red.
$mD = New-Mutant 'mut-d-blocks' "if (`$verdict) { Write-HookOutput `$verdict }" "if (`$verdict) { Write-HookOutput `$verdict; exit 2 }"
Score 'M-D1 mutant APPLIED (a pass turned into a block)' ([bool]$mD) 'anchor not found in the hook'
$r = Invoke-Mutant (New-GrepPayload $repo '' $repo) $mD
Score 'M-D2 mutant RAN (non-empty output)' ($r -and [bool]$r.Stdout) "mutant produced nothing; exit=$($r.Exit) err=$($r.Stderr)"
Score 'M-D3 assertion Z1 FLIPS under the mutant' ($r -and $r.Exit -ne 0) "Z1 would still pass against a hook that blocks: exit=$($r.Exit)"

# ------------------------------------------------------------------------------------------------
try { Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction Stop } catch {}

$total = $script:pass + $script:fail + $script:skip
Write-Output ''
Write-Output ('PASS={0}  FAIL={1}  SKIP={2}  TOTAL={3}  EXPECTED={4}' -f $script:pass, $script:fail, $script:skip, $total, $EXPECTED)
if ($script:failed.Count -gt 0) { Write-Output "failed: $($script:failed -join ', ')" }
if ($total -ne $EXPECTED) { Write-Output 'FAIL: the case total does not match EXPECTED'; exit 1 }
if ($script:fail -gt 0) { exit 1 }
exit 0
