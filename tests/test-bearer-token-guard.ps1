# Tests for hooks\bearer-token-guard.ps1.
#
# The hook denies a Bash or PowerShell command whose TEXT carries a bearer token as a literal (rules T1 to
# T4 in its header). This suite proves it both ways in one run: every pass case has a deny twin one input
# away, and a mutant built at run time from the hook under test, with the deny removed, must let the known
# positive through.
#
# TOKENS: every fake token is ASSEMBLED AT RUN TIME (a letter and a digit, repeated). No token-shaped
# literal is in this file or in the hook (case S2 checks both), and nothing prints a command or a token.
#
# Prints PASS: or FAIL: per case, then one line of counts. Exit 0 only when no case failed and the total
# equals $EXPECTED. A case that throws counts as a failure, and a case that never ran breaks the total.

$ErrorActionPreference = 'Stop'
$EXPECTED = 61

$guard = Join-Path $PSScriptRoot '..\hooks\bearer-token-guard.ps1'
$psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
Write-Output ('interpreter: ' + (Get-Process -Id $PID).Path + ' ' + $PSVersionTable.PSVersion + '; children: ' + $psExe)

$T = Join-Path $env:TEMP ('bearer-guard-test-' + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $T | Out-Null

$script:pass = 0; $script:fail = 0; $script:skip = 0
trap {
    $script:fail++
    Write-Output ('FAIL: a case threw: ' + $_.Exception.Message)
    continue
}
function Check([string]$name, $cond) {
    if ($cond) { Write-Output "PASS: $name"; $script:pass++ } else { Write-Output "FAIL: $name"; $script:fail++ }
}
function Run([string]$file, [string]$payload) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $file + '"'
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($payload)
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd(); $err = $p.StandardError.ReadToEnd(); $p.WaitForExit()
    return @{ exit = $p.ExitCode; out = $out; err = $err }
}
function Pay([string]$command, [string]$tool = 'Bash') {
    return (@{ tool_name = $tool; cwd = $T; tool_input = @{ command = $command } } | ConvertTo-Json -Compress -Depth 6)
}
function IsDeny($r) { return ($r.exit -eq 0 -and $r.out -match '"permissionDecision"\s*:\s*"deny"' -and $r.out -match 'bearer-token-guard blocked') }
function IsPass($r) { return ($r.exit -eq 0 -and $r.out -notmatch '"permissionDecision"\s*:\s*"deny"') }

# ---- fake tokens, assembled at run time ----
function Fake([int]$n) {
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($sb.Length -lt $n) { [void]$sb.Append([char](97 + ($i % 26))); [void]$sb.Append([string]($i % 10)); $i++ }
    return $sb.ToString().Substring(0, $n)
}
$t39 = Fake 39; $t40 = Fake 40; $t41 = Fake 41; $t319 = Fake 319; $id36 = Fake 36
$low60 = 'x' * 60
$fakes = @($t39, $t40, $t41, $t319)
function NoLeak($r) { foreach ($f in $fakes) { if ($r.out.Contains($f) -or $r.err.Contains($f)) { return $false } }; return $true }

function GuardCase([string]$name, [string]$cmd, [bool]$deny, [string]$tool = 'Bash') {
    $r = Run $guard (Pay $cmd $tool)
    $script:last = $r
    if ($deny) { Check $name ((IsDeny $r) -and (NoLeak $r)) } else { Check $name ((IsPass $r) -and (NoLeak $r)) }
}

# ---- the known positive: a header file written with printf, then curl reading it ----
$known = 'printf ''%s'' ''authorization: Bearer ' + $t319 + ''' > "$S/hdr2.txt" && curl -sS -X POST "https://upload.example.invalid/v1/files" -H @"$S/hdr2.txt" -F "file=@page.html;type=text/html" | head -c 600'

# ============================ G: the known positive ============================
GuardCase 'G1 DENY: printf authorization: Bearer + 319 characters into a header file, Bash tool' $known $true
$r = $script:last
Check 'G2 the refusal names rule T1, the span length and the remedy' (
    $r.out -match 'rule T1' -and $r.out -match '319 token characters' -and $r.out -match 'file-writing tool' -and $r.out -match '-H @headers\.txt' -and $r.out -match 'Never echo, printf or assign the token')
Check 'G3 the refusal never quotes the token' (NoLeak $r)
GuardCase 'G4 DENY: the same command through the PowerShell tool name' $known $true 'PowerShell'

# ============================ OUT: the documented output shape ============================
$r = Run $guard (Pay $known)
$j = $null; try { $j = $r.out | ConvertFrom-Json } catch {}
Check 'OUT1 stdout is exactly one JSON object, and the exit code is 0' ($r.exit -eq 0 -and $null -ne $j -and $r.out.Trim().StartsWith('{') -and $r.out.Trim().EndsWith('}'))
Check 'OUT2 hookEventName and permissionDecision sit inside hookSpecificOutput' ($j.hookSpecificOutput.hookEventName -eq 'PreToolUse' -and $j.hookSpecificOutput.permissionDecision -eq 'deny')
Check 'OUT3 stderr is empty' (-not $r.err)
$r = Run $guard (Pay 'curl -H @headers.txt https://api.example.invalid/v1/me')
Check 'OUT4 a pass prints nothing at all' ($r.exit -eq 0 -and -not $r.out -and -not $r.err)

# ============================ P: every pass case, each with a deny twin one input away ============================
GuardCase 'P1 PASS: a header file referenced by path (curl -H @headers.txt)' 'curl -sS -X POST "https://upload.example.invalid/v1/files" -H @headers.txt -F "file=@a.png"' $false
GuardCase 'P1 twin DENY: the same curl after printf writes the header with a literal' ('printf ''%s'' ''authorization: Bearer ' + $t40 + ''' > headers.txt && curl -sS -X POST "https://upload.example.invalid/v1/files" -H @headers.txt -F "file=@a.png"') $true
GuardCase 'P2 PASS: Bearer $TOKEN' 'curl -H "Authorization: Bearer $TOKEN" https://api.example.invalid/v1/me' $false
GuardCase 'P2 twin DENY: Bearer + a 40-character literal' ('curl -H "Authorization: Bearer ' + $t40 + '" https://api.example.invalid/v1/me') $true
GuardCase 'P3 PASS: Bearer ${TOKEN}' 'curl -H "Authorization: Bearer ${TOKEN}" https://api.example.invalid/v1/me' $false
GuardCase 'P3 twin DENY: Bearer + a 41-character literal' ('curl -H "Authorization: Bearer ' + $t41 + '" https://api.example.invalid/v1/me') $true
GuardCase 'P4 PASS: PowerShell -Headers with Bearer $env:TOKEN' 'Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "Bearer $env:TOKEN" }' $false 'PowerShell'
GuardCase 'P4 twin DENY: PowerShell -Headers with Bearer + a literal' ('Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "Bearer ' + $t40 + '" }') $true 'PowerShell'
GuardCase 'P5 PASS: Bearer $(cat file)' 'curl -H "Authorization: Bearer $(cat /tmp/tok.txt)" https://api.example.invalid/v1/me' $false
GuardCase 'P5 twin DENY: the cat replaced by the literal' ('curl -H "Authorization: Bearer ' + $t40 + '" https://api.example.invalid/v1/me -o /tmp/me.json') $true
GuardCase 'P6 PASS: the words bearer and authorization in a commit message' 'git commit -m "Add a guard: a Bearer token typed into a command is denied, and authorization: headers go in a file"' $false
GuardCase 'P6 twin DENY: the same commit message carrying a literal after Bearer' ('git commit -m "Add a guard: Bearer ' + $t40 + ' typed into a command is denied"') $true
GuardCase 'P7 PASS: an echoed sentence with bearer and authorization' 'echo "The bearer scheme sends the token in the authorization header, never on the command line."' $false
GuardCase 'P7 twin DENY: lower-case bearer + a literal' ('echo "the bearer ' + $t40 + ' sent in the header"') $true
GuardCase 'P8 PASS: a span of 39 characters after Bearer' ('curl -H "Authorization: Bearer ' + $t39 + '" https://api.example.invalid/v1/me') $false
GuardCase 'P8 twin DENY: a span of 40 characters (the boundary)' ('curl -H "Authorization: Bearer ' + $t40 + '" https://api.example.invalid/v1/me') $true
GuardCase 'P9 PASS: Bearer $(op read op://...)' 'curl -H "Authorization: Bearer $(op read op://demo-vault/demo-item/credential)" https://api.example.invalid/v1/me' $false
GuardCase 'P9 twin DENY: the op read replaced by the literal' ('curl -H "Authorization: Bearer ' + $t40 + '" https://api.example.invalid/v1/me -s') $true
GuardCase 'P10 PASS: an op:// reference after Bearer' 'echo "authorization: Bearer op://demo-vault/demo-item/credential"' $false
GuardCase 'P10 twin DENY: a literal after Bearer' ('echo "authorization: Bearer ' + $t40 + '"') $true
GuardCase 'P11 PASS: Bearer %TOKEN% (cmd variable)' 'curl -H "Authorization: Bearer %TOKEN%" https://api.example.invalid/v1/me' $false
GuardCase 'P11 twin DENY: the same command after set TOKEN=<literal> (rule T3)' ('set TOKEN=' + $t40 + ' && curl -H "Authorization: Bearer %TOKEN%" https://api.example.invalid/v1/me') $true

# ============================ T2: authorization, any case, with or without a scheme word ============================
GuardCase 'T2a DENY: authorization: + a literal, no scheme word' ('printf ''authorization: ' + $t40 + ''' > h.txt') $true
GuardCase 'T2a twin PASS: the same with 39 characters' ('printf ''authorization: ' + $t39 + ''' > h.txt') $false
GuardCase 'T2b DENY: AUTHORIZATION: Basic + a literal' ('curl -H "AUTHORIZATION: Basic ' + $t40 + '" https://api.example.invalid/v1/me') $true
GuardCase 'T2c DENY: PowerShell hashtable Authorization = "token <literal>"' ('Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "token ' + $t40 + '" }') $true 'PowerShell'
GuardCase 'T2c twin PASS: the same with token $env:DEMO_TOKEN' 'Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "token $env:DEMO_TOKEN" }' $false 'PowerShell'
GuardCase 'T2d DENY: a quoted JSON key "Authorization": "token <literal>"' ('python -c ''import json; h={"Authorization": "token ' + $t40 + '"}''') $true

# ============================ T3: a variable assigned a literal in the same command ============================
GuardCase 'T3a DENY: T=<literal>; curl ... Bearer $T' ('T=' + $t40 + '; curl -H "Authorization: Bearer $T" https://api.example.invalid/v1/me') $true
GuardCase 'T3a twin PASS: T=$(cat file); curl ... Bearer $T' 'T=$(cat /tmp/tok.txt); curl -H "Authorization: Bearer $T" https://api.example.invalid/v1/me' $false
GuardCase 'T3b DENY: PowerShell $tok = ''<literal>'' then Bearer $tok' ('$tok = ''' + $t40 + '''; Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "Bearer $tok" }') $true 'PowerShell'
GuardCase 'T3b twin PASS: $tok read from a file at run time' '$tok = (Get-Content -Raw C:\demo\tok.txt).Trim(); Invoke-RestMethod -Uri https://api.example.invalid/v1/me -Headers @{ Authorization = "Bearer $tok" }' $false 'PowerShell'
GuardCase 'T3c DENY: export API_TOKEN="<literal>" then bearer ${API_TOKEN}' ('export API_TOKEN="' + $t40 + '" && curl -H "authorization: bearer ${API_TOKEN}" https://api.example.invalid/v1/me') $true

# ============================ T4: a script builds the value, and a token-like literal is in the command ============================
$t4miss = "python - <<'EOF'`nimport subprocess`nups=[(`"a.png`",`"" + $id36 + "`",`"" + $t319 + "`")]`nfor fn,fid,tok in ups:`n    subprocess.run([`"curl`",`"-s`",`"-H`",f`"authorization: Bearer {tok}`",`"-F`",f`"file=@{fn}`"])`nEOF"
GuardCase 'T4a DENY: tokens in a Python list, sent through f"authorization: Bearer {tok}"' $t4miss $true
$t4ok = "python - <<'EOF'`nimport subprocess`ntok=open(`"/tmp/tok.txt`").read().strip()`nsubprocess.run([`"curl`",`"-s`",`"-H`",f`"authorization: Bearer {tok}`",`"-F`",`"file=@a.png`"])`nEOF"
GuardCase 'T4a twin PASS: the same script with the token read from a file' $t4ok $false
GuardCase 'T4b DENY: printf authorization: Bearer %s with a token-like argument' ('printf ''authorization: Bearer %s'' ''' + $t319 + ''' > h.txt') $true
GuardCase 'T4b twin PASS: %s with a variable argument and a long path only' 'printf ''authorization: Bearer %s'' "$TOK" > /home/someone/projects/some-project/scratchpad/hdr.txt' $false
GuardCase 'T4b twin PASS: %s with a 60-character low-entropy literal' ('printf ''authorization: Bearer %s'' ''' + $low60 + ''' > h.txt') $false
GuardCase 'T4c DENY: "Bearer " + "<token-like>" concatenation' ('node -e ''const h = { authorization: "Bearer " + "' + $t319 + '" }''') $true
GuardCase 'T4d PASS: Bearer $TOKEN next to a base64-like payload' ('curl -H "Authorization: Bearer $TOKEN" -d ''{"img":"' + $t319 + '"}'' https://api.example.invalid/v1/up') $false

# ============================ F: the stated false positives, locked so they stay visible ============================
GuardCase 'F1 DENY (known false positive): an UNQUOTED path of 40+ characters right after the word Bearer' 'grep -rn Bearer /home/someone/projects/some-folder/another-folder/notes.md' $true
GuardCase 'F1 twin PASS: the same search with the word quoted' 'grep -rn "Bearer" /home/someone/projects/some-folder/another-folder/notes.md' $false
$blob = Fake 5000
GuardCase 'F2 DENY (known false positive): f"Bearer {tok}" next to a long base64-like payload' ("python - <<'EOF'`nimport subprocess`ntok=open(`"/tmp/tok.txt`").read().strip()`nimg=`"" + $blob + "`"`nsubprocess.run([`"curl`",`"-H`",f`"authorization: Bearer {tok}`",`"-d`",img])`nEOF") $true
GuardCase 'F2 twin PASS: the same script with the payload read from a file' ("python - <<'EOF'`nimport subprocess`ntok=open(`"/tmp/tok.txt`").read().strip()`nimg=open(`"/tmp/img.b64`").read()`nsubprocess.run([`"curl`",`"-H`",f`"authorization: Bearer {tok}`",`"-d`",img])`nEOF") $false

# ============================ Z: fail open ============================
$r = Run $guard 'not json {{{'
Check 'Z1 fail-open: a garbage payload (exit 0, no deny)' ($r.exit -eq 0 -and $r.out -notmatch 'deny')
$r = Run $guard ''
Check 'Z2 fail-open: an empty payload (exit 0)' ($r.exit -eq 0)
$r = Run $guard (@{ tool_name = 'Bash'; tool_input = @{ description = 'no command field' } } | ConvertTo-Json -Compress)
Check 'Z3 fail-open: no command field (exit 0, no deny)' ($r.exit -eq 0 -and $r.out -notmatch 'deny')

# ============================ S: no token-shaped literal in this file or the hook ============================
function TokenLikeCount([string]$text) {
    $n = 0
    foreach ($m in [regex]::Matches($text, '[A-Za-z0-9._~+/=-]{40,}')) {
        $v = $m.Value
        $run = 0; foreach ($rm in [regex]::Matches($v, '[A-Za-z0-9]+')) { if ($rm.Length -gt $run) { $run = $rm.Length } }
        if ($run -lt 24) { continue }
        $c = @{}; foreach ($ch in $v.ToCharArray()) { $k = [int]$ch; if ($c.ContainsKey($k)) { $c[$k]++ } else { $c[$k] = 1 } }
        $e = 0.0; foreach ($cv in $c.Values) { $p = $cv / $v.Length; $e -= $p * [Math]::Log($p, 2) }
        if ($e -ge 4.5) { $n++ }
    }
    return $n
}
Check 'S1 the token-like detector fires on a known positive' ((TokenLikeCount ('x = "' + $t319 + '"')) -eq 1)
$selfText = [System.IO.File]::ReadAllText($PSCommandPath)
$guardText = [System.IO.File]::ReadAllText($guard)
Check 'S2 no token-like literal in this suite file or in the hook' ((TokenLikeCount $selfText) -eq 0 -and $guardText -ne '' -and (TokenLikeCount $guardText) -eq 0)

# ============================ M: a mutant with the deny removed must let the positive through ============================
$target = '        if (-not $hit) { return $null }'
$hits = ([regex]::Matches($guardText, '(?m)^' + [regex]::Escape($target) + '\r?$')).Count
$mut = $guardText.Replace($target, '        [Console]::Error.WriteLine(''MUTANT-RAN''); return $null')
$mp = Join-Path $T 'bearer-token-guard.mutant.ps1'
[System.IO.File]::WriteAllText($mp, $mut)
$tk = $null; $pe = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($mp, [ref]$tk, [ref]$pe)
Check 'M1 mutant applied: the deny line found exactly once, replaced, and the mutant parses' (
    $hits -eq 1 -and $mut -ne $guardText -and $mut.Contains('MUTANT-RAN') -and -not $mut.Contains($target) -and @($pe).Count -eq 0)
$rm = Run $mp (Pay $known)
$rg = Run $guard (Pay $known)
Check 'M2 the mutant ran (its marker on stderr) and let the known positive through' ($rm.err -match 'MUTANT-RAN' -and (IsPass $rm))
Check 'M3 the real hook denies that identical input in the same run' (IsDeny $rg)

try { Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction Stop } catch {}
Check 'C1 cleanup: the temporary folder is gone' (-not (Test-Path -LiteralPath $T))

$total = $script:pass + $script:fail + $script:skip
Write-Output ''
Write-Output ('PASS={0}  FAIL={1}  SKIP={2}  TOTAL={3}  EXPECTED={4}' -f $script:pass, $script:fail, $script:skip, $total, $EXPECTED)
if ($total -ne $EXPECTED) { Write-Output 'FAIL: the case total does not match EXPECTED'; exit 1 }
if ($script:fail -gt 0) { exit 1 }
exit 0
