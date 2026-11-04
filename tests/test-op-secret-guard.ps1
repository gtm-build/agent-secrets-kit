# Tests for hooks\op-secret-guard.ps1.
#
# On an op command that would leak a plaintext secret, the hook must print a permissionDecision "deny"
# (exit 0 plus JSON). Every legitimate op form and every non-op command must pass. Each case checks BOTH
# the exit code AND stdout, for the Bash tool and the PowerShell tool.
#
# Vault, item and secret names here are invented. Nothing in this file touches 1Password.
#
# Prints PASS: or FAIL: per case, then one line of counts. Exit 0 only when no case failed and the total
# equals $EXPECTED. A case that throws counts as a failure, and a case that never ran breaks the total.

$ErrorActionPreference = 'Stop'
$EXPECTED = 84

$hook  = Join-Path $PSScriptRoot '..\hooks\op-secret-guard.ps1'
$psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
Write-Output ('interpreter: ' + (Get-Process -Id $PID).Path + ' ' + $PSVersionTable.PSVersion + '; children: ' + $psExe)

$script:pass = 0; $script:fail = 0; $script:skip = 0
trap {
    $script:fail++
    Write-Output ('FAIL: a case threw: ' + $_.Exception.Message)
    continue
}
function Check($name, $cond) {
    if ($cond) { Write-Output "PASS: $name"; $script:pass++ }
    else       { Write-Output "FAIL: $name"; $script:fail++ }
}

# Feed the hook raw stdin bytes, and read exit code, stdout and stderr separately.
function RunRaw([string]$payload) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $hook + '"'
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($payload)
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd(); $err = $p.StandardError.ReadToEnd(); $p.WaitForExit()
    return @{ exit = $p.ExitCode; out = $out; err = $err }
}
# $tool defaults to Bash; pass 'PowerShell' to exercise the PowerShell tool path.
function RunCmd($command, $tool = 'Bash') {
    $payload = @{ tool_name = $tool; cwd = 'C:\demo\repo'; tool_input = @{ command = $command } } | ConvertTo-Json -Compress
    return (RunRaw $payload)
}
function IsDeny($r) { return ($r.exit -eq 0 -and $r.out -match '"permissionDecision"\s*:\s*"deny"') }
function IsPass($r) { return ($r.exit -eq 0 -and -not (IsDeny $r)) }

$opq = '"C:\Program Files\1Password CLI\op.exe"'             # a quoted op path
$SR  = 'op://demo-vault/demo-item/password'                  # a secret field reference
$UR  = 'op://demo-vault/demo-item/username'                  # a non-secret field reference

# ============================ the documented output shape ============================
$r = RunCmd 'op item get demo-item --reveal'
Check "OUT1 exit code is 0, not 2, because the deny travels in the JSON" ($r.exit -eq 0)
$j = $null; try { $j = $r.out | ConvertFrom-Json } catch {}
Check "OUT2 stdout is exactly one JSON object" ($null -ne $j -and $r.out.Trim().StartsWith('{') -and $r.out.Trim().EndsWith('}'))
Check "OUT3 hookEventName is PreToolUse, inside hookSpecificOutput" ($j.hookSpecificOutput.hookEventName -eq 'PreToolUse')
Check "OUT4 permissionDecision is deny, inside hookSpecificOutput" ($j.hookSpecificOutput.permissionDecision -eq 'deny')
Check "OUT5 permissionDecisionReason says why and what to do" ($j.hookSpecificOutput.permissionDecisionReason -match 'plaintext secret' -and $j.hookSpecificOutput.permissionDecisionReason -match '--generate-password')
Check "OUT6 stderr is empty" (-not $r.err)
$r = RunCmd 'op vault list'
Check "OUT7 a pass prints nothing at all" ($r.exit -eq 0 -and -not $r.out -and -not $r.err)

# ============================ A1: --reveal ============================
$r = RunCmd 'op item get demo-item --vault demo-vault --reveal'
Check "A1 BLOCK: op item get --reveal (Bash)" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields password --reveal'
Check "A1 BLOCK: op item get --fields password --reveal" (IsDeny $r)
$r = RunCmd "& `$op item get demo-item --reveal" 'PowerShell'
Check "A1 BLOCK: & `$op ... --reveal (PowerShell tool, variable form)" (IsDeny $r)
$r = RunCmd ("& $opq item get demo-item --reveal") 'PowerShell'
Check "A1 BLOCK: & <quoted op.exe path> ... --reveal (PowerShell tool)" (IsDeny $r)

# ============================ A2: op read ============================
$r = RunCmd "op read $SR"
Check "A2 BLOCK: bare op read of a secret field (Bash)" (IsDeny $r)
$r = RunCmd "op read `"$SR`""
Check "A2 BLOCK: op read of a QUOTED secret reference" (IsDeny $r)
$r = RunCmd ("& $opq read `"$SR`"") 'PowerShell'
Check "A2 BLOCK: & <quoted op.exe> read <quoted reference> (PowerShell tool)" (IsDeny $r)
$r = RunCmd "op read $SR 2>`$null"
Check "A2 BLOCK: 2>`$null does not consume stdout" (IsDeny $r)
$r = RunCmd 'op read op://demo-vault/demo-item/token'
Check "A2 BLOCK: a custom field name is denied by default" (IsDeny $r)
$r = RunCmd 'op read "op://demo-vault/demo-item/api key"'
Check "A2 BLOCK: a quoted field name with a space is judged whole" (IsDeny $r)
$r = RunCmd 'op read op://demo-vault/demo-item/section/password'
Check "A2 BLOCK: a field inside a section" (IsDeny $r)
$r = RunCmd 'op read "op://demo-vault/demo-item/one-time password?attribute=otp"'
Check "A2 BLOCK: a reference with a query string" (IsDeny $r)
$r = RunCmd 'op read $ref'
Check "A2 BLOCK: a reference held in a variable cannot be judged" (IsDeny $r)
$r = RunCmd "op read $SR --output out.txt"
Check "A2 BLOCK: --output is not an op flag, so it is not a file sink" (IsDeny $r)
$r = RunCmd "op read `"$UR`""
Check "A2 PASS: op read of a non-secret field" (IsPass $r)
$r = RunCmd 'op read op://demo-vault/demo-item/section/username'
Check "A2 PASS: a non-secret field inside a section" (IsPass $r)
$r = RunCmd 'op read $ref > out.txt'
Check "A2 PASS: a variable reference redirected to a file" (IsPass $r)

# ============================ A3: --fields ============================
$r = RunCmd 'op item get demo-item --vault demo-vault --fields password'
Check "A3 BLOCK: --fields password" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields credential'
Check "A3 BLOCK: --fields credential" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields label=credential'
Check "A3 BLOCK: --fields label=<secret> is judged on the value" (IsDeny $r)
$r = RunCmd 'op item get demo-item --fields type=concealed'
Check "A3 BLOCK: --fields type=concealed" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields username,password'
Check "A3 BLOCK: a mixed field list, one secret is enough" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields notes'
Check "A3 BLOCK: notes is not treated as non-secret" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields username'
Check "A3 PASS: --fields username" (IsPass $r)
$r = RunCmd 'op item get demo-item --fields label=username,label=website'
Check "A3 PASS: a list of known non-secret labels" (IsPass $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --fields credential > .env'
Check "A3 PASS: redirected --fields writes to a file" (IsPass $r)

# ============================ A4: --format and --otp ============================
$r = RunCmd 'op item get demo-item --vault demo-vault --format json'
Check "A4 BLOCK: --format json" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --format=json'
Check "A4 BLOCK: --format=json" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --format yaml'
Check "A4 BLOCK: any --format other than human-readable" (IsDeny $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --format human-readable'
Check "A4 PASS: --format human-readable" (IsPass $r)
$r = RunCmd 'op item get demo-item --vault demo-vault --otp'
Check "A4 BLOCK: --otp prints the live code" (IsDeny $r)

# ============================ A5: op document get and op inject ============================
$r = RunCmd 'op document get demo-document'
Check "A5 BLOCK: op document get with no file sink" (IsDeny $r)
$r = RunCmd 'op document get demo-document --out-file demo.txt'
Check "A5 PASS: op document get --out-file" (IsPass $r)
$r = RunCmd 'op document get demo-document > demo.txt'
Check "A5 PASS: op document get redirected" (IsPass $r)
$r = RunCmd 'op inject -i template.tpl'
Check "A5 BLOCK: op inject with no sink prints the filled template" (IsDeny $r)
$r = RunCmd 'op inject'
Check "A5 BLOCK: op inject reading the template from stdin" (IsDeny $r)
$r = RunCmd 'op inject -i template.tpl -o out.txt'
Check "A5 PASS: op inject -o" (IsPass $r)
$r = RunCmd 'op inject -i template.tpl > out.txt'
Check "A5 PASS: op inject redirected" (IsPass $r)

# ============================ A6: op run ============================
$r = RunCmd 'op run --no-masking -- printenv DEMO_KEY'
Check "A6 BLOCK: op run --no-masking" (IsDeny $r)
$r = RunCmd 'op run -- npm start'
Check "A6 PASS: op run with masking on" (IsPass $r)

# ============================ B1: a literal value passed IN ============================
$r = RunCmd 'op item create --category login --title Demo --vault demo-vault username=u password=plainly-fake-value'
Check "B1 BLOCK: op item create with a literal password=" (IsDeny $r)
$r = RunCmd 'op item edit demo-item --vault demo-vault password=plainly-fake-value'
Check "B1 BLOCK: op item edit with a literal password=" (IsDeny $r)
$r = RunCmd 'op item create --category login --title T "password=fake value with space"'
Check "B1 BLOCK: a QUOTED literal password value" (IsDeny $r)
$r = RunCmd 'op item edit X "section.label[password]=abc123"'
Check "B1 BLOCK: a typed field section.label[password]=value" (IsDeny $r)
$r = RunCmd "`$x = op item create --title T password=plainly-fake-value" 'PowerShell'
Check "B1 BLOCK: the capture form still carries the literal in the command text" (IsDeny $r)
$r = RunCmd 'op item edit X token=plainly-fake-value'
Check "B1 BLOCK: op item edit token=literal" (IsDeny $r)
$r = RunCmd 'op item create --title T api_key=plainly-fake-value'
Check "B1 BLOCK: op item create api_key=literal" (IsDeny $r)
$r = RunCmd 'op item create --title T "api-token=abc 123"'
Check "B1 BLOCK: op item create api-token=literal (quoted, spaced)" (IsDeny $r)
$r = RunCmd 'op item create --category login --title T --vault demo-vault --generate-password'
Check "B1 PASS: --generate-password" (IsPass $r)
$r = RunCmd 'op item create --category login --title T --generate-password=20,letters,digits'
Check "B1 PASS: --generate-password=recipe" (IsPass $r)
$r = RunCmd 'op item edit X password='
Check "B1 PASS: an empty value is not a literal" (IsPass $r)
$r = RunCmd 'op item create --title T password=op://vault/item/field'
Check "B1 PASS: an op:// reference is not a literal" (IsPass $r)
$r = RunCmd 'op item create --title T password=$SECRET'
Check "B1 PASS: a bare `$SECRET carries a name, not the value" (IsPass $r)
$r = RunCmd 'op item create --title T "password=%SECRET%"'
Check "B1 PASS: a bare %SECRET% carries a name, not the value" (IsPass $r)
$r = RunCmd 'op item edit X "notes=my password=hint here"'
Check "B1 PASS: a notes= value that contains password= is not a field hit" (IsPass $r)

# ============================ sinks ============================
$r = RunCmd "op read `"$SR`" > .env"
Check "SINK PASS: op read secret > file" (IsPass $r)
$r = RunCmd "op read `"$SR`" | Out-File .env"
Check "SINK PASS: op read secret | Out-File" (IsPass $r)
$r = RunCmd "op read `"$SR`" | Set-Content .env"
Check "SINK PASS: op read secret | Set-Content" (IsPass $r)
$r = RunCmd "`$pw = op read `"$SR`"" 'PowerShell'
Check "SINK PASS: `$pw = op read secret (captured, not printed)" (IsPass $r)
$r = RunCmd "op read `"$SR`" --out-file .env"
Check "SINK PASS: op read secret --out-file" (IsPass $r)
$r = RunCmd "op read `"$SR`" | Tee-Object out.txt" 'PowerShell'
Check "SINK BLOCK: Tee-Object also writes to stdout" (IsDeny $r)

# ============================ variables, wrappers and iex ============================
$r = RunCmd "& `$opPath item get X --reveal" 'PowerShell'
Check "VAR BLOCK: & `$opPath ... --reveal" (IsDeny $r)
$r = RunCmd "& `$opExe item create --title T password=plainly-fake-value" 'PowerShell'
Check "VAR BLOCK: & `$opExe item create password=literal" (IsDeny $r)
$r = RunCmd "iex `"op read $SR`"" 'PowerShell'
Check "WRAP BLOCK: iex `"op read secret`"" (IsDeny $r)
$r = RunCmd "Invoke-Expression `"op item create --title T password=lit`"" 'PowerShell'
Check "WRAP BLOCK: Invoke-Expression op item create password=literal" (IsDeny $r)
$r = RunCmd 'sudo op item get X --reveal'
Check "WRAP BLOCK: sudo op ... --reveal" (IsDeny $r)
$r = RunCmd 'command op item get X --reveal'
Check "WRAP BLOCK: command op ... --reveal" (IsDeny $r)
$r = RunCmd "env FOO=bar op read $SR"
Check "WRAP BLOCK: env FOO=bar op read secret" (IsDeny $r)

# ============================ plain passes and mentions ============================
$r = RunCmd 'op item list --vault demo-vault'
Check "PASS: op item list" (IsPass $r)
$r = RunCmd 'op item get demo-item --vault demo-vault'
Check "PASS: op item get with no flags" (IsPass $r)
$r = RunCmd 'git commit -m "op item get X --reveal"'
Check "PASS: a commit message that mentions op ... --reveal" (IsPass $r)
$r = RunCmd "echo `"op read $SR`""
Check "PASS: an echo that mentions op read" (IsPass $r)
$r = RunCmd "Write-Output `"op item get X --reveal`"" 'PowerShell'
Check "PASS: Write-Output that mentions op ... --reveal" (IsPass $r)
$r = RunCmd 'develop --stop the loop'
Check "PASS: the letters op inside other words" (IsPass $r)

# ============================ fail open ============================
$r = RunRaw 'not json {{{'
Check "OPEN: a garbage payload passes" (IsPass $r)
$r = RunRaw ''
Check "OPEN: an empty payload passes" (IsPass $r)
$r = RunCmd $null
Check "OPEN: a missing command field passes" (IsPass $r)

$total = $script:pass + $script:fail + $script:skip
Write-Output ''
Write-Output ('PASS={0}  FAIL={1}  SKIP={2}  TOTAL={3}  EXPECTED={4}' -f $script:pass, $script:fail, $script:skip, $total, $EXPECTED)
if ($total -ne $EXPECTED) { Write-Output 'FAIL: the case total does not match EXPECTED'; exit 1 }
if ($script:fail -gt 0) { exit 1 }
exit 0
