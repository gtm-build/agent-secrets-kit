# env-search-exclusion-guard.ps1: Claude Code PreToolUse hook for the Grep, Bash and PowerShell tools.
# Keeps env files out of directory-wide content searches, and says what it skipped.
#
# WHY: a content search across a folder can match inside .env and print a plaintext key in the tool
# result. That result goes into the local transcript and to the model API. Claude Code's Read deny rules
# cover the file tools, but its permissions page says they do not cover a command that reads files
# without naming them, such as `grep -r pattern .`. That is the gap this hook sits in.
#
# WHAT IT DOES
#   Grep tool, DIRECTORY-scoped search  -> REWRITES the tool input, appending the globs
#                                          !.env !.env.*  to whatever glob the searcher supplied,
#                                          and tells Claude what was skipped.
#   Bash grep / rg, recursive, simple    -> REWRITES the command, inserting --exclude / --glob
#                                          flags after the command word, and tells Claude.
#   anything else it recognises as a
#   content search over a directory      -> WARNS Claude and the user, changes nothing.
#   everything else                      -> silent, no output, no change.
#
# IT NEVER BLOCKS. There is no path through this file that denies a tool call, and every failure mode
# (unparseable payload, missing path, unreadable tree, its own bug) is a plain pass. A guard whose failure
# mode is "the session cannot search" would be worse than the problem it solves.
#
# NAMING THE FILE STILL WORKS, ON PURPOSE. A search whose path IS an env file, or whose glob already
# mentions env, or whose command already names .env, is left untouched. That is a deliberate act that
# shows in the transcript, which is the difference between reading a secret on purpose and sweeping one
# up by accident.
#
# THE ANNOUNCEMENT IS NOT OPTIONAL. A search that quietly returns fewer results teaches a session to
# trust an incomplete answer. So two things are always stated when anything is skipped: how many env
# files were skipped and which, and that "no matches" from a narrowed search is not a plain "no matches".
#
# HOW THE OUTPUT REACHES CLAUDE CODE. Read from the hooks reference, 2026-11-04:
#   - Plain stdout from a PreToolUse hook only reaches the debug log. So everything that must be seen goes
#     in one JSON object: hookSpecificOutput.additionalContext for Claude, and systemMessage for the user.
#   - additionalContext should read as factual statements. Text framed as system commands can trigger
#     Claude's prompt-injection defenses, so the wording below states facts.
#   - updatedInput REPLACES the whole input object. So this hook edits the PARSED input in place and
#     serialises it again. A partial object would silently drop the searcher's other parameters.
#   - No permissionDecision is sent with updatedInput, on purpose. "allow" would skip the permission
#     prompt, and this hook is not a permission system. The normal flow judges the rewritten input.
#   - In auto mode a call changed with no permissionDecision can be denied, because the server reviewed the
#     input Claude wrote. Claude can then issue the changed call itself. Its glob or command already
#     mentions env, so this hook leaves that call alone.
#
# ASCII ON STDOUT, UTF-8 ON STDIN. A rewrite sends the searcher's own text back, so a pattern holding a
# non-ASCII character must survive the round trip whatever the console code page is.
#
# Windows PowerShell 5.1.

$ErrorActionPreference = 'Continue'

# Returns the JSON to print as a string, or $null when there is nothing to say.
function Invoke-EnvSearchExclusionGuard {
    param([string]$Raw)

    # The two globs appended to a Grep search. The bare token !.env also excludes sub\.env, so these match
    # on the basename at any depth.
    $EXCL_GLOB = '!.env !.env.*'

    # Bounds on the count-and-name walk. These bound the ANNOUNCEMENT only. The exclusion itself is applied
    # whatever the walk returns, so a slow or unreadable tree can never weaken the protection. It can only
    # make the wording less precise, and the wording says so.
    $WALK_MAX_MS   = 1200
    $WALK_MAX_DIRS = 20000
    $NAME_LIST_MAX = 12

    # A hook stays silent unless it has something to say, and that includes stderr. A non-terminating cmdlet
    # error is not caught by the try/catch below, which is why the preference is set as well.
    $ErrorActionPreference = 'SilentlyContinue'

    try {
        if (-not $Raw) { return $null }
        try { $j = $Raw | ConvertFrom-Json } catch { return $null }
        if (-not $j) { return $null }

        $tool = [string]$j.tool_name
        if ($tool -ne 'Grep' -and $tool -ne 'Bash' -and $tool -ne 'PowerShell') { return $null }

        $ti = $j.tool_input
        if (-not $ti) { return $null }

        # ---- helpers -----------------------------------------------------------------------------

        # The env class: `.env` and `.env.*`. `.env.example` is inside `.env.*` and is skipped too. It is
        # named in the announcement like every other skipped file, so a searcher who wanted it can see it
        # and name it.
        function Test-EnvBasename([string]$n) {
            if (-not $n) { return $false }
            $l = $n.ToLowerInvariant()
            if ($l -eq '.env') { return $true }
            if ($l.StartsWith('.env.')) { return $true }
            return $false
        }

        function Get-EnvFilesUnder([string]$root) {
            $found  = New-Object System.Collections.Generic.List[string]
            $capped = $false
            $failed = $false
            try {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                $stack = New-Object System.Collections.Generic.Stack[string]
                $stack.Push($root)
                $dirs = 0
                while ($stack.Count -gt 0) {
                    if ($sw.ElapsedMilliseconds -gt $WALK_MAX_MS -or $dirs -ge $WALK_MAX_DIRS) { $capped = $true; break }
                    $d = $stack.Pop()
                    $dirs++
                    try {
                        # The filesystem filter keeps this cheap on a large tree. The exact test below is
                        # what decides, so `.envrc` and similar near-misses are not counted.
                        foreach ($f in [System.IO.Directory]::EnumerateFiles($d, '.env*')) {
                            $bn = [System.IO.Path]::GetFileName($f)
                            if (Test-EnvBasename $bn) { [void]$found.Add($f) }
                        }
                        foreach ($sd in [System.IO.Directory]::EnumerateDirectories($d)) {
                            # An env file inside .git was never in the result set, so counting it would
                            # overstate what was skipped.
                            if ([System.IO.Path]::GetFileName($sd) -eq '.git') { continue }
                            $stack.Push($sd)
                        }
                    } catch { continue }
                }
            } catch { $failed = $true }
            return @{ Files = $found; Capped = $capped; Failed = $failed }
        }

        function Format-SkipList($scan, [string]$root) {
            $n = $scan.Files.Count
            $names = @()
            $take = [Math]::Min($n, $NAME_LIST_MAX)
            for ($i = 0; $i -lt $take; $i++) {
                $p = [string]$scan.Files[$i]
                $rel = $p
                try { if ($root -and $p.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { $rel = $p.Substring($root.Length).TrimStart('\', '/') } } catch {}
                $names += $rel
            }
            $list = ($names -join ', ')
            if ($n -gt $take) { $list = $list + ', and ' + ($n - $take) + ' more' }
            $countWord = "$n"
            if ($scan.Capped) { $countWord = "at least $n" }
            if ($scan.Failed) { $countWord = 'an unknown number of' }
            return @{ Count = $n; CountWord = $countWord; List = $list }
        }

        function New-Warning([string]$forClaude, [string]$forUser) {
            $payload = [PSCustomObject]@{
                systemMessage      = $forUser
                hookSpecificOutput = [PSCustomObject]@{
                    hookEventName     = 'PreToolUse'
                    additionalContext = $forClaude
                }
            }
            return ($payload | ConvertTo-Json -Compress -Depth 8)
        }

        function New-Rewrite($updatedInput, [string]$forClaude) {
            $payload = [PSCustomObject]@{
                hookSpecificOutput = [PSCustomObject]@{
                    hookEventName     = 'PreToolUse'
                    updatedInput      = $updatedInput
                    additionalContext = $forClaude
                }
            }
            return ($payload | ConvertTo-Json -Compress -Depth 12)
        }

        # A separate sentence on purpose: a session that reports a negative has to be able to quote it.
        function Get-ScopeClause([string]$countWord) {
            return "Result scope: a search with no matches here means no matches outside the $countWord excluded env file(s). It does not mean no matches in the whole tree."
        }

        # ---- Grep tool ---------------------------------------------------------------------------
        if ($tool -eq 'Grep') {
            $path = $null
            if ($ti.PSObject.Properties['path']) { $path = [string]$ti.path }
            $glob = $null
            if ($ti.PSObject.Properties['glob']) { $glob = [string]$ti.glob }

            # An explicit env decision by the searcher is left alone.
            if ($glob -and $glob -match '(?i)env') { return $null }

            $root = $null
            if ($path) {
                $bn = ''
                try { $bn = [System.IO.Path]::GetFileName($path) } catch { $bn = '' }
                if (Test-EnvBasename $bn) { return $null }            # the path IS an env file: deliberate
                $exists = $false
                $isDir  = $false
                try {
                    if (Test-Path -LiteralPath $path) {
                        $exists = $true
                        $isDir = [bool]((Get-Item -LiteralPath $path -Force).PSIsContainer)
                    }
                } catch { $exists = $false }
                if (-not $exists) { return $null }                    # cannot reason about it: leave it alone
                if (-not $isDir)  { return $null }                    # a named file is not a directory sweep
                $root = $path
            } else {
                $root = [string]$j.cwd
                if (-not $root) { return $null }
                try { if (-not (Test-Path -LiteralPath $root)) { return $null } } catch { return $null }
            }

            $scan = Get-EnvFilesUnder $root
            # Nothing to skip and the walk finished: change nothing and say nothing. With no env files under
            # the root the exclusion would change no result, so a "no matches" really is a plain one.
            if ($scan.Files.Count -eq 0 -and -not $scan.Capped -and -not $scan.Failed) { return $null }

            $newGlob = $EXCL_GLOB
            if ($glob -and $glob.Trim()) { $newGlob = ($glob.Trim() + ' ' + $EXCL_GLOB) }
            if ($ti.PSObject.Properties['glob']) { $ti.glob = $newGlob }
            else { $ti | Add-Member -NotePropertyName 'glob' -NotePropertyValue $newGlob -Force }

            $f = Format-SkipList $scan $root
            $msg = "env-search-exclusion: env files are skipped in content searches by default. Skipped $($f.CountWord) file(s) under $root"
            if ($f.List) { $msg = $msg + ": $($f.List)" }
            $msg = $msg + ". The globs '$EXCL_GLOB' were added to this Grep call. An env file can still be searched by putting its full path in the Grep 'path' parameter. " + (Get-ScopeClause $f.CountWord)
            return (New-Rewrite $ti $msg)
        }

        # ---- Bash and PowerShell shell commands ---------------------------------------------------
        $cmd = $null
        if ($ti.PSObject.Properties['command']) { $cmd = [string]$ti.command }
        if (-not $cmd) { return $null }

        # A command that already mentions .env is the searcher being explicit, in either direction (naming
        # the file, or already excluding it). Deliberately broad: a false skip here costs nothing, and a
        # false rewrite could break a working command.
        if ($cmd -match '(?i)\.env') { return $null }

        $trim = $cmd.Trim()
        if (-not $trim) { return $null }
        $tokens = @($trim -split '\s+')
        $first  = [string]$tokens[0]
        $fl = $first.Trim('"', "'").ToLowerInvariant()
        try { $fl = [System.IO.Path]::GetFileName($fl) } catch {}
        $fl = $fl -replace '\.exe$', ''

        $isGrepFamily = ($fl -eq 'grep' -or $fl -eq 'egrep' -or $fl -eq 'fgrep')
        $isRg         = ($fl -eq 'rg' -or $fl -eq 'ripgrep')
        $isPsSearch   = ($fl -eq 'select-string' -or $fl -eq 'sls' -or $fl -eq 'findstr')
        if (-not ($isGrepFamily -or $isRg -or $isPsSearch)) { return $null }

        # grep and findstr search only what they are given unless told to recurse. A non-recursive call is
        # naming its files, which is the deliberate act this hook must not interfere with.
        if ($isGrepFamily -or $fl -eq 'findstr') {
            $recursive = $false
            foreach ($t in $tokens) {
                if ($t -eq '--recursive' -or $t -eq '-r' -or $t -eq '-R' -or $t -eq '/s' -or $t -eq '/S') { $recursive = $true; break }
                if ($t -match '^-[A-Za-z]+$' -and $t -cmatch '[rR]') { $recursive = $true; break }
            }
            if (-not $recursive) { return $null }
        }

        # Root for the count. The last token that is an existing directory wins. Otherwise the session cwd,
        # which is what a bare recursive search defaults to.
        $root = [string]$j.cwd
        for ($i = $tokens.Count - 1; $i -ge 1; $i--) {
            $cand = ([string]$tokens[$i]).Trim('"', "'")
            if (-not $cand -or $cand.StartsWith('-') -or $cand.StartsWith('/')) { continue }
            # A shell token is not necessarily a path. A pipe, a redirect or a brace makes Test-Path raise
            # "Illegal characters in path", so screen the token before asking the filesystem about it.
            if ($cand.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { continue }
            try { if ((Test-Path -LiteralPath $cand) -and (Get-Item -LiteralPath $cand -Force).PSIsContainer) { $root = $cand; break } } catch {}
        }
        if (-not $root) { return $null }
        try { if (-not (Test-Path -LiteralPath $root)) { return $null } } catch { return $null }

        $scan = Get-EnvFilesUnder $root
        if ($scan.Files.Count -eq 0 -and -not $scan.Capped -and -not $scan.Failed) { return $null }
        $f = Format-SkipList $scan $root

        # A command this hook cannot take apart with certainty is NEVER rewritten. Any shell metacharacter,
        # substitution or continuation puts it out of scope, because the flags would land in the wrong
        # segment. Those calls get a warning instead.
        $complex = ($trim -match '[|;&<>`]') -or ($trim -match '\$\(') -or ($trim -match '\$\{') -or ($trim -match '[\r\n]')

        if ($tool -eq 'Bash' -and ($isGrepFamily -or $isRg) -and -not $complex) {
            if ($isRg) { $ins = "--glob '!.env' --glob '!.env.*'" }
            else       { $ins = "--exclude='.env' --exclude='.env.*'" }
            $newCmd = $first + ' ' + $ins + $trim.Substring($first.Length)
            if ($ti.PSObject.Properties['command']) { $ti.command = $newCmd }
            else { $ti | Add-Member -NotePropertyName 'command' -NotePropertyValue $newCmd -Force }

            $msg = "env-search-exclusion: env files are skipped in content searches by default. Skipped $($f.CountWord) file(s) under $root"
            if ($f.List) { $msg = $msg + ": $($f.List)" }
            $msg = $msg + ". The command was rewritten to add " + $ins + ". An env file can still be searched by naming it in the command. " + (Get-ScopeClause $f.CountWord)
            return (New-Rewrite $ti $msg)
        }

        # Warning only. The search runs unchanged, so env files were IN SCOPE and their contents may now be
        # in the transcript. The user is told as well, because only the user can rotate the credential.
        $why = 'this shell command was left unchanged'
        if ($complex) { $why = 'this shell command contains a pipe, redirect, substitution or multiple segments, so it was left unchanged rather than risk breaking it' }
        $msg = "env-search-exclusion: WARNING, env files were IN SCOPE of this content search and $why. In scope: $($f.CountWord) file(s) under $root"
        if ($f.List) { $msg = $msg + ": $($f.List)" }
        $msg = $msg + ". If the command printed a plaintext secret, that value is now in the transcript on disk, and the credential should be treated as exposed and rotated. The flags --exclude='.env' --exclude='.env.*' (grep) and --glob '!.env' --glob '!.env.*' (rg) exclude them."
        $forUser = "env-search-exclusion WARNING: $($f.CountWord) env file(s) were in scope of a content search that ran unchanged. If a value was printed, treat that credential as exposed and rotate it."
        return (New-Warning $msg $forUser)
    }
    catch { return $null }
}

# Claude Code sends UTF-8 on stdin. [Console]::In decodes with the console code page, so read the bytes.
function Read-HookInput {
    if (-not [System.Console]::IsInputRedirected) { return '' }
    $reader = New-Object System.IO.StreamReader([System.Console]::OpenStandardInput(), (New-Object System.Text.UTF8Encoding($false)))
    return $reader.ReadToEnd()
}

# Every non-ASCII character is written as a JSON escape, so the text survives whatever code page reads it.
function Write-HookOutput([string]$json) {
    $ascii = [regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
    [System.Console]::Out.Write($ascii)
}

trap { exit 0 }
$verdict = Invoke-EnvSearchExclusionGuard -Raw (Read-HookInput)
if ($verdict) { Write-HookOutput $verdict }
exit 0
