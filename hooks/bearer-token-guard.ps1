# bearer-token-guard.ps1: Claude Code PreToolUse hook for the Bash and PowerShell tools.
# Denies a shell command whose text carries a bearer token as a literal.
#
# WHY: the command string is what the transcript and any shell log keep word for word. A session that
# writes a header file with `printf 'authorization: Bearer <token>' > headers.txt` puts the token in all
# of them. The correct path costs nothing: write the header file with the file-writing tool and reference
# it by path. So this hook denies. It does not only warn.
#
# DECISION: deny (exit 0 plus one JSON object on stdout, the form the hooks reference documents) when the
# command string carries a token as a LITERAL in its text, in any of these shapes. A token character is
# [A-Za-z0-9._~+/=-], and a span is 40 or more of them in a row.
#   T1  the word Bearer (any case) followed by whitespace and a span.
#   T2  authorization (any case), an optional closing quote, then ':' or '=', an optional opening quote, an
#       optional scheme word (Bearer, Basic, token, ...), then a span. The '=' and quote forms are there
#       because PowerShell writes a header as @{ Authorization = "..." } and JSON writes
#       "Authorization": "...".
#   T3  the value after Bearer or authorization is a variable ($NAME, ${NAME}, $env:NAME, %NAME%) and the
#       SAME command assigns that variable a span (NAME=..., export NAME=..., $NAME = '...',
#       $env:NAME = '...'). The literal is still in the command text. The variable only moved it. This is
#       the first shape a session reaches for after T1 and T2 refuse the direct form.
#   T4  the Bearer value is built by a script (a {name} or {0} placeholder, a %s format or a "Bearer " + x
#       concatenation) AND the command carries a TOKEN-LIKE literal anywhere: a span with a letter-or-digit
#       run of 24 or more and 4.5 or more bits of entropy per character. This catches tokens held in a
#       Python list and sent through f"authorization: Bearer {tok}", which T1 to T3 cannot see.
#       Shell $VAR and $(...) values are deliberately not T4 triggers, so a correctly sourced token next to
#       a base64 payload is not caught by T4.
#
# PASS (must never block): a header file referenced by path (curl -H @headers.txt); Bearer $TOKEN,
#   Bearer ${TOKEN}, Bearer $env:TOKEN, Bearer $(cat ...), Bearer %TOKEN% and any other variable or
#   substitution whose value is not assigned a literal in the same command; the word bearer or
#   authorization in prose, a comment, a commit message or an echoed sentence; a span shorter than 40
#   characters; an op read, an op:// reference or a {{ op://... }} template (':' and '{' are not token
#   characters, so no span forms).
#
# KNOWN FALSE POSITIVES:
#   F1  '/' '.' '-' and '_' are token characters, so an UNQUOTED path of 40 or more characters right after
#       the word Bearer or authorization: is a span (grep -rn Bearer /some/long/path). The refusal says how
#       to rephrase: quote the word.
#   F2  T4 cannot tell a token from a base64 PAYLOAD: a script that builds the Bearer value from a
#       placeholder and also carries a long base64 blob in the same command is denied. The rephrase is to
#       read the payload from a file.
#
# NOT CAUGHT:
#   R1  This hook stops the command from RUNNING. It cannot remove the command text from the transcript:
#       the model has already written it. The refusal tells the session to treat the token as exposed.
#   R2  A concatenated, placeholder or printf-argument token is caught only when it is token-like (T4). A
#       low-entropy or short-run one is not. A token set through [Environment]::SetEnvironmentVariable, a
#       dict value taken from a bare identifier ({"Authorization": auth}), or a header other than
#       authorization (X-Api-Key, PRIVATE-TOKEN) is not caught.
#   R3  A token shorter than 40 characters, or one holding a character outside the set, is not caught.
#
# The refusal never quotes the matched text. It names the rule and the span length only.
#
# FAILS OPEN: any error inside this hook lets the command through, so a bug here cannot stop every shell
# command in a session. Windows PowerShell 5.1.

$ErrorActionPreference = 'Continue'

# Returns $null when the command carries no literal token, else @{ Rule; Desc } for the FIRST hit in rule
# order T1, T2, T3, T4. Never throws.
function Find-BearerTokenLiteral {
    param([string]$Command)
    try {
        if ([string]::IsNullOrEmpty($Command)) { return $null }
        if ($Command -notmatch '(?i)bearer|authorization') { return $null }

        $span = '[A-Za-z0-9._~+/=-]{40,}'

        # T1: Bearer, whitespace, span.
        $m = [regex]::Match($Command, '(?i)\bbearer\s+(' + $span + ')')
        if ($m.Success) {
            return @{ Rule = 'T1'; Desc = 'a literal of ' + $m.Groups[1].Length + ' token characters after the word Bearer' }
        }

        # T2: authorization, ':' or '=', optional quotes, optional scheme word, span.
        $m = [regex]::Match($Command, '(?i)\bauthorization["'']?\s*[:=]\s*["'']?(?:[A-Za-z][A-Za-z0-9_-]*\s+)?(' + $span + ')')
        if ($m.Success) {
            return @{ Rule = 'T2'; Desc = 'a literal of ' + $m.Groups[1].Length + ' token characters after authorization' }
        }

        # T3: a variable in the value position, assigned a span in the same command.
        $nameRe = '(?:\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)%)'
        $refs = @(
            [regex]::Matches($Command, '(?i)\bbearer\s+["'']?' + $nameRe)
            [regex]::Matches($Command, '(?i)\bauthorization["'']?\s*[:=]\s*["'']?(?:[A-Za-z][A-Za-z0-9_-]*\s+)?["'']?' + $nameRe)
        )
        $seen = @{}
        foreach ($rf in $refs) {
            if (-not $rf -or -not $rf.Success) { continue }
            $name = $rf.Groups[1].Value
            if (-not $name) { $name = $rf.Groups[2].Value }
            if (-not $name) { continue }
            $key = $name.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $assignRe = '(?i)(?<![A-Za-z0-9_])(?:\$(?:env:)?)?' + [regex]::Escape($name) + '\s*=\s*["'']?(' + $span + ')'
            $a = [regex]::Match($Command, $assignRe)
            if ($a.Success) {
                return @{ Rule = 'T3'; Desc = 'a literal of ' + $a.Groups[1].Length + ' token characters assigned to the variable ' + $name + ', which the command then sends as the bearer or authorization value' }
            }
        }

        # T4: the Bearer value is built by a script AND the command carries a token-like literal anywhere.
        if ($Command -match '(?i)\bbearer(?:\s+(?:\{[^}\s]{1,40}\}|%[sb])|\s*["''][ \t]*\+)') {
            foreach ($tm in [regex]::Matches($Command, $span)) {
                $tv = $tm.Value
                $maxRun = 0
                foreach ($rm in [regex]::Matches($tv, '[A-Za-z0-9]+')) { if ($rm.Length -gt $maxRun) { $maxRun = $rm.Length } }
                if ($maxRun -lt 24) { continue }
                $counts = @{}
                foreach ($ch in $tv.ToCharArray()) { $ck = [int]$ch; if ($counts.ContainsKey($ck)) { $counts[$ck]++ } else { $counts[$ck] = 1 } }
                $ent = 0.0
                foreach ($cv in $counts.Values) { $p = $cv / $tv.Length; $ent -= $p * [Math]::Log($p, 2) }
                if ($ent -ge 4.5) {
                    return @{ Rule = 'T4'; Desc = 'a token-like literal of ' + $tm.Length + ' characters, while the command builds the Bearer value from a placeholder or a concatenation' }
                }
            }
        }
        return $null
    }
    catch { return $null }
}

# Returns the deny JSON as a string, or $null when the command may run.
function Invoke-BearerTokenGuard {
    param([string]$Raw)
    try {
        if (-not $Raw) { return $null }
        try { $j = $Raw | ConvertFrom-Json } catch { return $null }
        if (-not $j) { return $null }
        $cmd = $j.tool_input.command
        if (-not $cmd) { return $null }

        $hit = Find-BearerTokenLiteral -Command ([string]$cmd)
        if (-not $hit) { return $null }

        $reason = "bearer-token-guard blocked: this command carries a token as a literal in its text (" + $hit.Desc + ", rule " + $hit.Rule + "). It was not run. Its text, token included, is already in this session's transcript, so treat that token as exposed: let a short-lived one expire, rotate a long-lived one. Do this instead: write the header file with the file-writing tool, then reference it by path, for example curl -H @headers.txt; in PowerShell, build -Headers from that file read at run time. Never echo, printf or assign the token in a command. If the word here is prose or a search term and a path follows it, put the word in quotes."
        $out = @{ hookSpecificOutput = @{
            hookEventName            = "PreToolUse"
            permissionDecision       = "deny"
            permissionDecisionReason = $reason
        } }
        return ($out | ConvertTo-Json -Depth 5 -Compress)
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
$verdict = Invoke-BearerTokenGuard -Raw (Read-HookInput)
if ($verdict) { [System.Console]::Out.Write($verdict) }
exit 0
