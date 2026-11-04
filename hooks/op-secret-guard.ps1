# op-secret-guard.ps1: Claude Code PreToolUse hook for the Bash and PowerShell tools.
# Denies 1Password CLI (`op`) commands that would put a plaintext secret in the transcript.
#
# WHY: when Claude runs `op`, two things reach the model API and the local transcript: whatever the
# command prints to stdout or stderr, and the command string itself. Either can carry a plaintext
# secret. This hook is a mechanical backstop, so a session cannot leak a secret through `op` by mistake.
#
# DECISION: deny (exit 0 plus one JSON object on stdout, the form the hooks reference documents) when
# the command INVOKES `op` as its command (not a quoted mention inside echo or a commit message) AND
# any of these holds:
#
#   Group A: a secret comes OUT on stdout. Blocked only when no file or capture consumes stdout.
#     A1  the flag --reveal appears. A plain `op item get` conceals secret fields and --reveal is the
#         documented way to turn that off.
#     A2  `op read`, unless every op:// reference names a known non-secret field. `op read` prints the
#         field's plaintext. A reference held in a variable (`op read $ref`) cannot be judged from the
#         command text, so it is denied too.
#     A3  `op item get --fields <list>`, unless every field is a known non-secret name. An unknown name
#         is denied, and selectors such as `label=credential` or `type=concealed` are judged on the
#         value after the equals sign.
#     A4  `op item get --format <anything but human-readable>`, and `op item get --otp`. Structured
#         output carries every field of the item in one object, and --otp prints the live code.
#     A5  `op document get` and `op inject` with no output file. Documents hold SSH keys and
#         certificates, and `op inject` prints the template with every reference filled in.
#     A6  `op run --no-masking`. `op run` hides secrets on stdout and stderr by default, and this flag
#         turns that off.
#     Whether op conceals the A3 and A4 forms is not assumed either way. Testing it would mean printing
#     a live credential. They are blocked regardless: on a credential boundary a false block costs a
#     rephrase, and a false allow leaks a secret.
#
#   Group B: a plaintext secret goes IN on the command line. Redirection is irrelevant here, because
#            the literal is already in the command string.
#     B1  `op item create` or `op item edit` with a literal value in a concealed field: password=,
#         credential=, a typed field such as [password]=, [otp]=, [concealed]=, or a common custom name
#         (token=, api_key=, api_token=, pat=, pin=, passphrase=, secret=, otp=).
#         Allowed when --generate-password is present, or when the value is empty, an op:// reference,
#         or a bare $var, ${var} or %var%, since the command text then carries only a name.
#
# ALLOW (must never block): `op item create ... --generate-password`; `op item list`; `op vault list`;
#   `op item get X` with no flags from the list above; `op item get X --fields username`;
#   `op read op://vault/item/username`; `op inject -i tpl -o out`; `op run -- <cmd>`;
#   `op read op://.../password > file`, or piped into Out-File, Set-Content or Add-Content, or written by
#   op's own -o / --out-file flag; `$x = op read op://.../password` (captured, not printed); any command
#   that is not `op`; and any quoted mention, such as `echo "op item get X --reveal"`.
#   `| Tee-Object` is NOT a safe sink, because it also passes the text on to stdout.
#
# WRAPPERS: sudo, command, env, nice, timeout, doas and xargs are stripped before the command word is
# read, and `iex "op ..."` or `Invoke-Expression "op ..."` is unwrapped and checked again.
#
# NOT CAUGHT: `op` inside a command substitution, such as `echo $(op read ...)`, because the same shape
# is the safe way to pass a secret to curl. `op` called from a script file. OP_FORMAT set in the
# environment, which has the same effect as --format.
#
# FALSE-POSITIVE DISCIPLINE: `op` must be the head token of a statement, after stripping VAR=val
# prefixes and a PowerShell call operator. Statements are split on && || ; and newline only, never on a
# single pipe, so a consumer such as `op read ... | Out-File` stays visible in the same statement.
#
# FAILS OPEN: any error inside this hook lets the command through, so a bug here cannot stop every shell
# command in a session. Windows PowerShell 5.1.

$ErrorActionPreference = 'Continue'

# Returns the deny JSON as a string, or $null when the command may run.
function Invoke-OpSecretGuard {
    param([string]$Raw)
    try {
        if (-not $Raw) { return $null }
        try { $j = $Raw | ConvertFrom-Json } catch { return $null }
        if (-not $j) { return $null }
        $cmd = $j.tool_input.command
        if (-not $cmd) { return $null }

        # Cheap early-out. It covers a bare `op` token AND a PowerShell variable whose name starts with
        # "op" ($op, $opPath, $opExe). `$opPath` has no word boundary after "op", so a plain \bop\b test
        # would drop exactly the forms Test-OpHead recognizes.
        if ($cmd -notmatch '(?i)(\bop\b|\$\{?op)') { return $null }

        # Field names that hold no secret. `notes` is deliberately NOT here: a notes field routinely
        # holds a pasted secret.
        $safeFields = @('username','user','login','title','url','website',
                        'tag','tags','category','id','uuid','vault','email','name','version',
                        'created','updated','createdat','updatedat','lasteditedby','state')

        # ---- nested helpers ----

        # Strip the head of a statement: leading VAR=val prefixes, then a PowerShell call operator, then
        # return the first token (respecting quotes) and the remainder. Never throws.
        function Get-Head([string]$body) {
            $b = $body
            if ($null -eq $b) { return $null }
            $b = $b.TrimStart()
            while ($b -match '^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|''[^'']*''|[^\s]+)\s+') {
                $b = $b.Substring($Matches[0].Length)
            }
            if ($b -match '^[.&]\s+') { $b = $b.Substring($Matches[0].Length) }
            $b = $b.TrimStart()
            if ($b -match '^("([^"]*)"|''([^'']*)''|(\S+))') {
                $tokenRaw = $Matches[1]
                if     ($Matches[2]) { $unq = $Matches[2] }
                elseif ($Matches[3]) { $unq = $Matches[3] }
                else                 { $unq = $Matches[4] }
                $rest = $b.Substring($tokenRaw.Length)
                return @{ Head = $unq; Rest = $rest }
            }
            return $null
        }

        function Test-OpHead([string]$h) {
            if (-not $h) { return $false }
            # PowerShell variable whose name starts with 'op' ($op, ${op}, $opPath, $opExe)
            if ($h -match '^\$\{?[Oo][Pp][A-Za-z0-9_]*\}?$') { return $true }
            $base = $h -replace '^.*[\\/]', ''
            $base = $base.Trim('"', "'")
            return ($base -imatch '^op(\.exe)?$')
        }

        function QuoteStrip([string]$s) {
            if ($null -eq $s) { return '' }
            return ($s -replace '"[^"]*"', '""' -replace "'[^']*'", "''")
        }

        # Is stdout consumed by a file redirect (>, >>, 1>, but NOT stderr 2>), a file-writing pipe, or
        # op's own -o / --out-file flag? Tee-Object is deliberately NOT a consumer: it writes the file AND
        # passes the text on to stdout, so the plaintext still reaches the transcript.
        function Test-Consumed([string]$st) {
            $s = QuoteStrip $st
            $s = $s -replace '(?i)\b2>>?', ' '          # drop stderr redirects so 2>$null is not "consumed"
            if ($s -match '(?<![>&])>{1,2}(?!&)\s*[^\s>]') { return $true }
            if ($s -match '(?i)\|\s*(Out-File|Set-Content|Add-Content)\b') { return $true }
            if ($s -match '(?i)(?<!\S)--out-file(?![\w-])') { return $true }
            if ($s -match '(?i)(?<!\S)-o(?![\w-])\s+\S') { return $true }
            return $false
        }

        function Test-SafeField([string]$field) {
            $name = $field -replace '[^A-Za-z0-9]', ''
            return ($safeFields -contains $name.ToLower())
        }

        function New-Deny() {
            $reason = "op-secret-guard blocked: this op command would expose a plaintext secret to the session transcript and the model API. Secrets can be created in the vault with --generate-password, and read in the 1Password app or browser extension. A redirected or captured read into a file, and a --generate-password create, are allowed."
            $out = @{ hookSpecificOutput = @{
                hookEventName            = "PreToolUse"
                permissionDecision       = "deny"
                permissionDecisionReason = $reason
            } }
            return ($out | ConvertTo-Json -Depth 5 -Compress)
        }

        # Strip leading exec-wrapper tokens so `sudo op ...`, `command op ...` and `env FOO=bar op ...`
        # all resolve to op as the head.
        function Remove-Wrappers([string]$b) {
            if ($null -eq $b) { return '' }
            $b = $b.TrimStart()
            $wrappers = @('sudo', 'command', 'env', 'nice', 'timeout', 'doas', 'xargs')
            for ($i = 0; $i -lt 6; $i++) {
                while ($b -match '^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|''[^'']*''|[^\s]+)\s+') { $b = $b.Substring($Matches[0].Length) }
                $m = [regex]::Match($b, '^\s*([^\s]+)\s+')
                if (-not $m.Success) { break }
                $tok = $m.Groups[1].Value.Trim('"', "'")
                $base = ($tok -replace '^.*[\\/]', '').ToLower()
                if ($wrappers -contains $base) {
                    $b = $b.Substring($m.Value.Length)
                    if ($base -eq 'timeout' -and $b -match '^\s*[\d.]+[a-z]?\s+') { $b = $b.Substring($Matches[0].Length) }
                    continue
                }
                break
            }
            return $b
        }

        function Get-FirstString([string]$s) {
            if ($null -eq $s) { return '' }
            $m = [regex]::Match($s, '"([^"]*)"|''([^'']*)''')
            if ($m.Success) {
                if ($m.Groups[1].Success) { return $m.Groups[1].Value }
                return $m.Groups[2].Value
            }
            return $s.Trim()
        }

        # Analyze ONE statement. Returns the deny JSON if it would leak a secret, else $null.
        # Recurses through iex and Invoke-Expression string arguments, with a depth bound.
        function Test-OpStatement([string]$stmt, [int]$depth) {
            if ($depth -gt 3) { return $null }
            if ([string]::IsNullOrWhiteSpace($stmt)) { return $null }

            # Capture form `$x = <cmd>`: stdout is captured, not printed. Peel it off but remember it, so
            # Group A treats it as consumed while Group B still evaluates.
            $isCaptured = $false
            $body = $stmt
            if ($stmt -match '^\s*\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*(.*)$') { $isCaptured = $true; $body = $Matches[1] }

            $body = Remove-Wrappers $body

            $head = Get-Head $body
            if (-not $head) { return $null }

            if ($head.Head -imatch '^(iex|iex\.exe|Invoke-Expression)$') {
                $inner = Get-FirstString $head.Rest
                if ($inner -and $inner -ne $stmt) { return (Test-OpStatement $inner ($depth + 1)) }
                return $null
            }

            if (-not (Test-OpHead $head.Head)) { return $null }

            $rest = $head.Rest
            if ($null -eq $rest) { $rest = '' }
            $restStripped = QuoteStrip $rest
            $consumed = $isCaptured -or (Test-Consumed $stmt)

            # ---- Group B: op item create/edit with a literal secret ----
            $isItem       = ($restStripped -match '(?<!\S)item(?!\w)')
            $isCreateEdit = ($restStripped -match '(?<!\S)(create|edit)(?!\w)')
            if ($isItem -and $isCreateEdit) {
                if ($rest -notmatch '(?i)--generate-password') {
                    # Tokenize respecting quotes, so `"password=a b"` is ONE token and a value that merely
                    # CONTAINS "password=" (notes="my password=x") is a `notes=` token, not a hit.
                    foreach ($tk in [regex]::Matches($rest, '(?:"[^"]*"|''[^'']*''|[^\s"''])+')) {
                        $t = $tk.Value -replace '"', '' -replace "'", ''
                        if ($t -match '(?i)^(?:[^\s=]*\[(?:password|otp|credential|concealed)\]|password|credential|token|api[_-]?key|api[_-]?token|pat|pin|passphrase|secret|otp)=(.*)$') {
                            $val = $Matches[1]
                            # Not a literal secret if empty, an op:// reference, or a bare variable: the
                            # command text then carries the variable NAME, not the expanded value.
                            if ($val -and $val.Trim() -ne '' -and $val -notmatch '^(?i)op://' -and $val -notmatch '^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%)$') {
                                return (New-Deny)
                            }
                        }
                    }
                }
            }

            # Everything below is a secret coming OUT on stdout, so a consumed statement stops here.
            if ($consumed) { return $null }

            # ---- A1: --reveal ----
            if ($restStripped -match '(?<!\S)--reveal(?![\w-])') { return (New-Deny) }

            # ---- A2: op read ----
            if ($restStripped -match '(?<!\S)read(?!\w)') {
                $refs = [regex]::Matches($rest, '(?i)"(op://[^"]*)"|''(op://[^'']*)''|(op://[^\s"''|<>]+)')
                if ($refs.Count -eq 0) { return (New-Deny) }
                foreach ($r in $refs) {
                    $ref = ''
                    foreach ($g in 1, 2, 3) { if ($r.Groups[$g].Success) { $ref = $r.Groups[$g].Value } }
                    $field = (($ref -split '\?')[0] -split '/')[-1]
                    if (-not (Test-SafeField $field)) { return (New-Deny) }
                }
            }

            # ---- A5: op document get, and op inject with no output file ----
            if (($restStripped -match '(?<!\S)document(?!\w)') -and ($restStripped -match '(?<!\S)get(?!\w)')) { return (New-Deny) }
            if ($restStripped -match '(?<!\S)inject(?!\w)') { return (New-Deny) }

            # ---- A6: op run with masking turned off ----
            if (($restStripped -match '(?<!\S)run(?!\w)') -and ($restStripped -match '(?<!\S)--no-masking(?![\w-])')) { return (New-Deny) }

            # ---- A3 and A4: op item get forms that emit field values ----
            if ($isItem -and ($restStripped -match '(?<!\S)get(?!\w)')) {
                $fm = [regex]::Match($rest, '(?i)(?<!\S)--fields(?:=|\s+)("[^"]*"|''[^'']*''|\S+)')
                if ($fm.Success) {
                    foreach ($fv in (($fm.Groups[1].Value.Trim('"', "'")) -split ',')) {
                        $fn = $fv.Trim()
                        if (-not $fn) { continue }
                        # `label=credential` and `type=concealed`: judge the value, not the key.
                        if ($fn -match '(?i)^(?:label|type)=(.+)$') { $fn = $Matches[1] }
                        $fn = ($fn -split '\.')[-1]                  # section.field -> field
                        if (-not (Test-SafeField $fn)) { return (New-Deny) }
                    }
                }

                # Any --format other than op's concealing default denies, which needs no assumption
                # about op's list of formats.
                $fmt = [regex]::Match($rest, '(?i)(?<!\S)--format(?:=|\s+)("[^"]*"|''[^'']*''|\S+)')
                if ($fmt.Success) {
                    $fmtVal = $fmt.Groups[1].Value.Trim('"', "'").ToLower()
                    if ($fmtVal -ne 'human-readable') { return (New-Deny) }
                }
                if ($rest -match '(?i)(?<!\S)--otp(?![\w-])') { return (New-Deny) }
            }

            return $null
        }

        # Split on statement separators ONLY, so a consumer in a pipeline stays visible.
        foreach ($st in [regex]::Split($cmd, '&&|\|\||;|\r?\n')) {
            $deny = Test-OpStatement $st 0
            if ($deny) { return $deny }
        }

        return $null
    }
    catch { return $null }
}

# Claude Code sends UTF-8 on stdin. [Console]::In decodes with the console code page, so read the bytes.
function Read-HookInput {
    if (-not [System.Console]::IsInputRedirected) { return '' }
    $reader = New-Object System.IO.StreamReader([System.Console]::OpenStandardInput(), (New-Object System.Text.UTF8Encoding($false)))
    return $reader.ReadToEnd()
}

trap { exit 0 }
$verdict = Invoke-OpSecretGuard -Raw (Read-HookInput)
if ($verdict) { [System.Console]::Out.Write($verdict) }
exit 0
