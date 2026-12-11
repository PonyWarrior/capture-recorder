# Capture recorder launcher (start with "Record capture.cmd"). Checks everything first, records the official client's
# traffic into logs\capture-<time>.*, checks the capture while you play, and stops cleanly. M = marker, N = next item (a new
# part), C = check, S = stop. See README.md. -Exe (or -Game) <the game's exe or its install folder>: the install to
# record; without it, the game running now, else the only install found (several: you are asked to pick).
param([Alias('Game')][string]$Exe)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$logs = Join-Path $here 'logs'
$host.UI.RawUI.WindowTitle = 'Capture recorder'

function Say($text, $color = 'Gray') { Write-Host $text -ForegroundColor $color }
function Big($text, $color) { Say ''; Say ('=' * 70) $color; Say "  $text" $color; Say ('=' * 70) $color; Say '' }
function Quit($text) { Big $text Red; Read-Host 'Press Enter to close this window' | Out-Null; exit 1 }
# Python, stdout and stderr as text lines; $LASTEXITCODE is its exit code. Windows PowerShell 5.1 turns a native
# command's stderr into an error record, which 'Stop' above would make fatal.
function Py { $ErrorActionPreference = 'Continue'; & python @args 2>&1 | ForEach-Object { "$_" } }

Clear-Host
Big 'CAPTURE RECORDER: records the official game''s network traffic' Cyan
Say 'Do NOT close this window while recording: press S here to stop.'
Say ''

# ---- 1. Checks -------------------------------------------------------------------------------------------------------
Say '[1/4] Checking Python and its packages ...'
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { Quit 'Python is not installed (or not on PATH).' }
Py -c "import frida, pefile" | Out-Null
if ($LASTEXITCODE -ne 0) {
    if ((Read-Host 'The Python packages frida and pefile are missing. Install them now? (Y/N)') -notmatch '^[Yy]') { Quit 'Cannot record without frida and pefile.' }
    Py -m pip install frida pefile | ForEach-Object { Say "  $_" }
    Py -c "import frida, pefile" | Out-Null
    if ($LASTEXITCODE -ne 0) { Quit 'Installing frida/pefile failed (see above).' }
}
Say '      OK' Green

# The risk warning (README.md), asked once: only yes goes on (consent.py; run.py refuses until it was accepted)
& { $ErrorActionPreference = 'Continue'; & python (Join-Path $here 'consent.py') }
if ($LASTEXITCODE -ne 0) { Quit 'The risk was not accepted: nothing was recorded.' }

Say '[2/4] Checking that the recorder fits this game version ...'
# The install to record (client_version.py --find): -Exe, else the game running now (the build that will be
# recorded), else the only install in the Steam libraries / standalone folders. Several or none: the user picks.
$running = @(Get-Process PathOfExileSteam, PathOfExile -ErrorAction SilentlyContinue | ForEach-Object { $_.Path } | Where-Object { $_ })
$given = $Exe
while ($true) {
    $pickArgs = @('--find') + @($given | Where-Object { $_ }) + @(if (-not $given) { $running | ForEach-Object { '--running'; $_ } })
    $found = @(Py (Join-Path $here 'client_version.py') @pickArgs)
    if ($LASTEXITCODE -eq 0 -and $found) { $exe = $found[-1]; break }
    $found | ForEach-Object { Say "      $_" Yellow }
    $given = (Read-Host 'Paste the full path of the game exe (or its install folder) to record').Trim('" ')
}
Say "      Game: $exe"
# only builds listed in verified-versions.json (README.md, 'Verified client versions'); run.py checks again
$ver = @(Py (Join-Path $here 'client_version.py') $exe)
$verCode = $LASTEXITCODE
if ($verCode -ne 0) {
    $ver | ForEach-Object { Say "      $_" Yellow }
    # client_version.py exit codes (its docstring): 1 not verified, 4 verified-versions.json unreadable, else the exe
    if ($verCode -eq 1) { Quit 'This client build is not verified: the recorder only records verified builds (see above).' }
    if ($verCode -eq 4) { Quit "The recorder's verified-versions.json couldn't be read (see above): get a fresh copy of the recorder." }
    Quit "The game exe couldn't be read, so its build can't be checked (see above)."
}
$sigs = @(Py (Join-Path $here 'capture_sigs.py') $exe)
$sigOk = $LASTEXITCODE -eq 0 -and @($sigs | Where-Object { $_ -match '1 match\(es\)' }).Count -eq 3 -and -not ($sigs -match 'UNKNOWN')
if (-not $sigOk) {
    $sigs | ForEach-Object { Say "      $_" Yellow }
    $f = Join-Path $logs "sigs-failed-$(Get-Date -Format yyyyMMdd-HHmmss).txt"
    New-Item -ItemType Directory -Force $logs | Out-Null
    $sigs | Set-Content $f -Encoding utf8
    Quit "The game was updated and the recorder no longer fits it. See README.md, 'A new client build', with this file: $f"
}
Say '      OK (3/3 hooks found)' Green

Say '[3/4] Checking the game is closed ...'
# this exe only: other copies of the game (another install or checkout) may run, the recorder leaves them alone
$exe = (Resolve-Path -LiteralPath $exe).Path   # exists (checked above); relative to this window's folder
$base = [IO.Path]::GetFileNameWithoutExtension($exe)
# as run.py compares (junctions, links and short names resolved): a process reports its real path
$real = "$(Py -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' $exe)".Trim()
while (Get-Process $base -ErrorAction SilentlyContinue | Where-Object { $_.Path -and [IO.Path]::GetFullPath($_.Path) -in $exe, $real }) {
    Read-Host '      Path of Exile is running. CLOSE THE GAME, then press Enter' | Out-Null
}
# A recorder of this exe left running by a window that was closed instead of stopped (recorders of other copies
# of the game are not ours to stop)
$stale = @(Get-CimInstance Win32_Process -Filter "Name like 'python%'" | Where-Object {
    "$($_.CommandLine)" -match 'record-all\.js' -and "$($_.CommandLine)".IndexOf("`"$exe`"", [StringComparison]::OrdinalIgnoreCase) -ge 0 })
if ($stale) {
    if ((Read-Host '      An old recorder is still running (its window was closed). Stop it? (Y/N)') -notmatch '^[Yy]') { Quit 'Stop the old recorder first.' }
    $stale | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}
Say '      OK' Green

# ---- 2. Start the recorder ------------------------------------------------------------------------------------------
New-Item -ItemType Directory -Force $logs | Out-Null
$name = "capture-$(Get-Date -Format yyyyMMdd-HHmmss)"
$p = Join-Path $logs $name
$records, $log, $stopFile, $rotateFile, $partsFile = "$p.jsonl", "$p.log", "$p.stop", "$p.rotate", "$p.parts.txt"
Say 'What to record?'
Say '  1 = full capture (every message; Enter)'
Say '  2 = sample capture (only the first 3 messages of each kind, per part: small files)'
$sample = (Read-Host 'Choice (1/2)').Trim() -eq '2'
$extra = if ($sample) { @('--samples', '3') } else { @() }
Say '[4/4] Starting the recorder ...'
$proc = Start-Process python -PassThru -WindowStyle Hidden -WorkingDirectory $here -RedirectStandardOutput "$p.out.txt" -RedirectStandardError "$p.err.txt" -ArgumentList (@(
    '"frida\run.py"', "`"$exe`"", '--follow', '--records', "`"$records`"", '--log', "`"$log`"", '--stop-file', "`"$stopFile`"",
    '--rotate-file', "`"$rotateFile`"") + $extra + @('"frida\record-all.js"'))
Start-Sleep 2
if ($proc.HasExited) { Quit "The recorder did not start: $(Get-Content "$p.err.txt" -Raw)" }
# OBS (optional): its recording starts now, gets a chapter at each N and stops at S (obs_sync.py; one line if no OBS)
$obsOut = @(Py (Join-Path $here 'obs_sync.py') $p start)
$obsCode = $LASTEXITCODE   # 0 ok, 3 no OBS (grey), 4 password/settings wrong, 1 failed (yellow)
$obs = $obsCode -eq 0 -or ($obsCode -eq 1 -and (Test-Path "$p.obs.txt"))   # 1 + log: started, then failed: stop it at S
$obsOut | ForEach-Object { Say $_ $(if ($obsCode -eq 0) { 'Green' } elseif ($obsCode -eq 3) { 'DarkGray' } else { 'Yellow' }) }

Big 'NOW START PATH OF EXILE FROM STEAM' Yellow
Say "Files: $logs\$name.*$(if ($sample) { '  (sample capture)' })"
if (-not $obs) { Say 'Also start a screen recording if you want one (Win+Alt+R).' }

# Parts: N ends the current part (one item) and starts the next; part 1 is $records, part k is "$p-part<k>.jsonl".
$part = 1; $cur = $records; $labels = @{}; $results = @{}
function PartFile($k) { if ($k -eq 1) { $records } else { "$p-part$k.jsonl" } }
function PartText($k) { "part $k" + $(if ($labels[$k]) { " ($($labels[$k]))" } else { '' }) }

function Check($file = $cur, [switch]$Recording) {
    if (-not (Test-Path $file) -or (Get-Item $file).Length -eq 0) { Say 'Nothing recorded yet in this part.' Yellow; return 2 }
    $opt = @(); if ($Recording) { $opt += '--recording' }   # the markers file is scrubbed at S: checked then
    $out = @(Py (Join-Path $here 'check_capture.py') @opt $file)
    $code = $LASTEXITCODE
    Say ''
    foreach ($l in $out) { Say "  $l" $(if ($l -match '^OK') { 'Green' } elseif ($l -match '^(LEAK|UNVERIFIED|NOLIST)') { 'Red' } else { 'Yellow' }) }
    if ($code -eq 1) { Big 'A SECRET OR A NAME WAS RECORDED: press S, close the game, the files will be deleted' Red }
    elseif ($code -eq 3) { Say '  This capture is not from a verified client build (UNVERIFIED above).' Red }
    elseif ($code -eq 4) { Say "  The client build wasn't checked: the recorder's verified-versions.json couldn't be read (NOLIST above)." Red }
    elseif ($code -eq 0) { Say '  All checks passed.' Green }
    return $code
}

# M: a numbered marker at this moment (time taken when the loop reads the key: within ~0.3 s, or after a running C/N), an OBS chapter, then an optional label.
# The marker is saved first, so closing the window at the label prompt keeps it; the label comes as a second line.
# capture_summary.py places each in its part, record and zone.
$markerN = 0
# AltGr is Ctrl+Alt on Windows: AltGr+C types a character on some layouts, it must not stop the recording
function IsCtrlC($k) { $k.Key -eq 'C' -and ($k.Modifiers -band [ConsoleModifiers]::Control) -and -not ($k.Modifiers -band [ConsoleModifiers]::Alt) }
# Reads the recorder's new log lines and returns the state (waiting, recording, detached); also called during a marker.
function Poll {
    if (Test-Path $log) {
        $lines = @(Get-Content $log -Encoding utf8)
        foreach ($l in @($lines | Select-Object -Skip $script:lastLine) | Where-Object { $_ }) {
            if ($l -match '"type": "error"') { Big "RECORDER ERROR: $l" Red; Say 'Press S, close the game, and keep this window''s text.' Red }
            elseif ($l -match '^\{"attached"' -and $script:state -ne 'recording') {
                $script:state = 'recording'
                Big 'RECORDING part 1. Log in and play. M = marker, N = next item, C = check this part, S = stop.' Green
                Say 'M marks a moment (e.g. right before you open a strongbox): numbered, with an optional label and an OBS chapter.'
                Say 'Check (C) once you are in town and have walked a few steps, and again after your first zone change.'
                Say 'Several items in one session: after each item press N (the item is saved and checked, recording goes on).'
            }
            elseif ($l -match '^\{"detached"') { $script:state = 'detached'; Big 'The game closed or restarted: recording ended.' Yellow }
        }
        $script:lastLine = $lines.Count
    }
    return $script:state
}
# Returns a key (S, N, C, M) typed alone as the label, or S for Ctrl+C, for the loop to run next; else ''.
function Marker {
    # the state again just before writing: the game may have closed since the key (the final scrub rewrites the file)
    if ((Poll) -ne 'recording') { Say 'Not recording: the game closed.' Yellow; return '' }
    $script:markerN++
    $n = $script:markerN
    # invariant culture: some cultures (fi-FI) write the time with dots, which no reader parses
    $time = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    try { Add-Content "$p.markers.txt" -Encoding utf8 (@{ marker = $n; time = $time; label = '' } | ConvertTo-Json -Compress) }
    catch { Say "Marker $n not saved ($($_.Exception.Message)); recording goes on." Red; return '' }
    if ($obs) { Py (Join-Path $here 'obs_sync.py') $p marker "marker $n" | ForEach-Object { Say "  $_" } }
    # keys typed during the OBS call are the start of the label (a label typed at once must not stop the recording);
    # only Ctrl+C stops, Enter ends the label
    # The label prompt reads keys the same way (not Read-Host), so Ctrl+C stops there too and Backspace edits it all.
    $typed = ''; $echo = $false
    while ($true) {
        if (-not $echo -and -not [Console]::KeyAvailable) {   # the OBS call is over and no key is waiting: prompt
            Write-Host -NoNewline "Marker $n at $time. Short label (Enter = none; S, N, C or M alone = no label, run that key): $typed"
            $echo = $true
        }
        $k = [Console]::ReadKey($true)
        if (IsCtrlC $k) {
            if ($echo) { Write-Host '' }
            Say "Marker $n saved; stopping." Green; return 'S'
        }
        elseif ($k.Key -eq 'Enter') { if ($echo) { Write-Host '' }; break }
        elseif ($k.Key -eq 'Backspace') {
            if ($typed) {   # an emoji is two UTF-16 units: erase both
                $cut = if ($typed.Length -ge 2 -and [char]::IsLowSurrogate($typed[-1]) -and [char]::IsHighSurrogate($typed[-2])) { 2 } else { 1 }
                $typed = $typed.Substring(0, $typed.Length - $cut); if ($echo) { Write-Host -NoNewline "`b `b" }
            }
        }
        elseif (-not [char]::IsControl($k.KeyChar) -and $typed.Length -lt 200 -and ($typed.Length -lt 199 -or -not [char]::IsHighSurrogate($k.KeyChar)) -and (-not [char]::IsLowSurrogate($k.KeyChar) -or ($typed -and [char]::IsHighSurrogate($typed[-1])))) { $typed += $k.KeyChar; if ($echo) { Write-Host -NoNewline $k.KeyChar } }
    }
    # keys still waiting after Enter (a pasted second line, typing on) are not commands: drop them, Ctrl+C still stops
    $ignored = 0; $stop = $false
    while ([Console]::KeyAvailable) { $k = [Console]::ReadKey($true); if (IsCtrlC $k) { $stop = $true } else { $ignored++ } }
    if ($ignored) { Say "$ignored key(s) typed after Enter ignored." Yellow }
    if ($stop) { Say "Marker $n saved; stopping." Green; return 'S' }
    $label = $typed.Trim()
    if ('S', 'N', 'C', 'M' -ccontains $label) { return $label }   # upper case only: a label 's' stays a label
    $shown = ''
    if ($label -and (Poll) -ne 'recording') { Say "Label not saved: the game closed while you typed it; marker $n is saved." Yellow; return '' }
    if ($label) {
        try { Add-Content "$p.markers.txt" -Encoding utf8 (@{ marker = $n; label = $label } | ConvertTo-Json -Compress); $shown = " ($label)" }
        catch { Say "Label not saved ($($_.Exception.Message)); marker $n is." Red }
    }
    Say "Marker $n saved$shown. Recording part $part ... (M = marker, N = next item, C = check, S = stop)" Green
    return ''
}

function Banner {
    $done = @(1..($part - 1) | ForEach-Object { "$(PartText $_): $(@{0='OK';1='LEAK';2='OK (some WAIT)';3='UNVERIFIED';4='NOLIST'}[[int]$results[$_]])" })
    Big "RECORDING part $part. M = marker, N = next item, C = check this part, S = stop." Green
    if ($done) { Say "Saved so far: $($done -join '; ')" Cyan }
}

# N: end this part while the recorder stays attached; scrub, decode and check it, ask for a label; part k+1 records on.
function NextPart {
    if (-not (Test-Path $cur) -or (Get-Item $cur).Length -eq 0) { Say 'Nothing recorded in this part yet: N ignored.' Yellow; return }
    $skip = @(Get-Content $log -Encoding utf8).Count
    New-Item -ItemType File -Force $rotateFile | Out-Null
    Say 'Splitting (the finished part is scrubbed first) ...'
    $deadline = (Get-Date).AddMinutes(10)   # the scrub of the finished part grows with the part
    while ((Test-Path $rotateFile) -and (Get-Date) -lt $deadline -and -not $proc.HasExited) { Start-Sleep -Milliseconds 200 }
    $m = @(Get-Content $log -Encoding utf8 | Select-Object -Skip $skip | Where-Object { $_ -match '^\{"rotated"' }) | Select-Object -Last 1
    if (-not $m) {   # run.py records on if it splits later; the stop finds its parts on disk
        Remove-Item $rotateFile -ErrorAction SilentlyContinue
        Say 'The recorder did not answer: still recording (C checks the part it had).' Red; return
    }
    $r = $m | ConvertFrom-Json
    if ($null -eq $r.rotated) { Say "Not split: $($r.reason)" Yellow; return }
    if ($r.error) { Say "RECORDER: $($r.error)" Red }
    $done = $script:part; $doneFile = $script:cur
    $script:part = [int]$r.rotated; $script:cur = Join-Path $logs $r.records
    Say ''
    Say "Part $done saved ($($r.count) messages). Recording goes on into part $script:part." Green
    if ($obs) { Py (Join-Path $here 'obs_sync.py') $p marker "part $script:part" | ForEach-Object { Say "  $_" } }
    $label = (Read-Host "Short label for part $done, e.g. card exchange (Enter = none)").Trim()
    $labels[$done] = $label
    Add-Content $partsFile -Encoding utf8 "part $done`t$(Split-Path $doneFile -Leaf)`t$label"
    # run.py scrubbed the finished part with every name learned so far (one part: N stays quick in a long session; the
    # earlier parts get later names at stop). Only if that failed: scrub it here (with the session's other parts as context).
    if ($r.error) { Py (Join-Path $here 'scrub_capture.py') --no-text $doneFile | ForEach-Object { Say "  $_" } }   # run.py writes the .log
    Py (Join-Path $here 'capture_decode.py') $doneFile | Out-Null
    Say "Check of $(PartText $done):"
    $results[$done] = Check $doneFile -Recording
    Banner
}

# ---- 3. Recording loop ----------------------------------------------------------------------------------------------
[Console]::TreatControlCAsInput = $true
$state = 'waiting'; $lastLine = 0
$stopped = $false; $userStop = $false
try {
    while (-not $proc.HasExited) {
        Poll | Out-Null
        if ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            $ctrlC = IsCtrlC $k
            $key = "$($k.Key)"
            if ($key -eq 'M') {
                if ($state -ne 'recording') { Say "Not recording$(if ($state -eq 'waiting') { ' yet: start the game first' } else { ': the game closed' })." Yellow }
                else {   # an M label: the next marker; the state again for an N label
                    do { $key = Marker } while ($key -eq 'M' -and (Poll) -eq 'recording'); Poll | Out-Null
                    if ($key -eq 'M') { Say 'Not recording: the game closed.' Yellow }
                }
            }
            if ($key -eq 'S' -or $ctrlC) { $userStop = $true; break }
            if ($key -eq 'C') { Check -Recording | Out-Null; Say ''; Say "Recording part $part ... (M = marker, N = next item, C = check, S = stop)" }
            if ($key -eq 'N') {
                if ($state -ne 'recording') { Say "Not recording$(if ($state -eq 'waiting') { ' yet: start the game first' } else { ': the game closed' })." Yellow } else { NextPart }
            }
        }
        Start-Sleep -Milliseconds 300
    }
} finally {
    New-Item -ItemType File -Force $stopFile | Out-Null   # run.py detaches cleanly (also if this window gets Ctrl-C'd)
    Say 'Stopping: the recorder detaches and scrubs the whole session (a few seconds per 100 MB) ...'
    $stopped = $proc.WaitForExit(600000)
    [Console]::TreatControlCAsInput = $false
}

# ---- 4. Stop and final check ----------------------------------------------------------------------------------------
if (-not $stopped) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Remove-Item "$p*.scrub.tmp" -ErrorAction SilentlyContinue
    Say 'The recorder did not stop in 10 minutes and was killed before its final scrub: a name it learned late may be left in earlier records.' Red
}
Remove-Item $stopFile, $rotateFile -ErrorAction SilentlyContinue
Big 'RECORDER STOPPED. You can close the game now.' Cyan
if ($obs) { Py (Join-Path $here 'obs_sync.py') $p stop | ForEach-Object { Say "  $_" } }
if (-not $userStop -and -not (Select-String -Path $log -Pattern '^\{"detached"' -Quiet -ErrorAction SilentlyContinue)) {
    Say "The recorder ended by itself (crashed or was killed, see $p.err.txt): whatever it recorded is kept and scrubbed now." Red
}
# the parts on disk (a split the launcher stopped waiting for may have happened later)
foreach ($f in @(Get-ChildItem "$p-part*.jsonl" -ErrorAction SilentlyContinue)) {
    if ($f.BaseName -match '-part(\d+)$') { $part = [Math]::Max($part, [int]$Matches[1]) }
}
$parts = @(1..$part | ForEach-Object { PartFile $_ } | Where-Object { Test-Path $_ })   # run.py drops an empty last part
if (-not $parts) {
    Say 'Nothing was recorded (the game was never started, or the recorder failed).' Yellow
    if (Test-Path "$p.markers.txt") {   # markers with no records to place them in, never scrubbed: removed
        Remove-Item "$p.markers.txt" -ErrorAction SilentlyContinue
        if (Test-Path "$p.markers.txt") { Say "Its markers file could not be deleted: $p.markers.txt (delete it yourself; its labels were not scrubbed)." Red }
        else { Say 'Its markers file was deleted.' Yellow }
    }
    if (Test-Path "$p.err.txt") { Get-Content "$p.err.txt" | Select-Object -Last 10 | ForEach-Object { Say "  $_" Yellow } }
    Read-Host 'Press Enter to close this window' | Out-Null
    exit 1
}
if ($part -gt 1 -and (Test-Path (PartFile $part))) {
    $labels[$part] = (Read-Host "Short label for part $part, the last one (Enter = none)").Trim()
    Add-Content $partsFile -Encoding utf8 "part $part`t$(Split-Path (PartFile $part) -Leaf)`t$($labels[$part])"
}
# run.py already scrubbed names and chat (all parts together); again here (e.g. it was killed), before the decode
# writes the text files
Py (Join-Path $here 'scrub_capture.py') @parts | ForEach-Object { Say "  $_" }
$scrubCode = $LASTEXITCODE
if ($scrubCode -ne 0) { Say 'Scrubbing names and chat FAILED: the check below says what is left.' Red }
foreach ($f in $parts) { Py (Join-Path $here 'capture_decode.py') $f | Out-Null }
# The session summary ($p.summary.json, $p.session.txt) checks every part on the way (check_capture.py)
Say ''
Say 'Session summary and check of every part:' Cyan
$sum = @(Py (Join-Path $here 'capture_summary.py') $records --exe $exe --scrub $scrubCode)
$code = $LASTEXITCODE
if ($sum -match '^Traceback') {   # the summary failed: say so, check the parts one by one as before
    $sum | Select-Object -Last 3 | ForEach-Object { Say "  $_" Yellow }
    Say 'The session summary could not be written (above); checking the parts:' Yellow
    $code = 0
    foreach ($k in 1..$part) {
        $f = PartFile $k
        if (-not (Test-Path $f)) { continue }
        if ($parts.Count -gt 1) { Say ''; Say "Check of $(PartText $k):" Cyan }
        $c = Check $f
        if ($c -eq 1 -or ($c -eq 4 -and $code -ne 1) -or ($c -eq 3 -and $code -notin 1, 4) -or ($c -eq 2 -and $code -eq 0)) { $code = $c }
    }
} else {
    foreach ($l in $sum) { Say "  $l" $(if ($l -match 'LEAK|UNVERIFIED|NOLIST|DIFFERS|NOT OK') { 'Red' } elseif ($l -match 'WAIT') { 'Yellow' } else { 'Gray' }) }
    if ($code -eq 1) { Big 'A SECRET OR A NAME WAS RECORDED (see LEAK above)' Red }
    elseif ($code -eq 0) { Say '  All checks passed.' Green }
}
$files = @(Get-ChildItem "$p.*", "$p-part*" -ErrorAction SilentlyContinue)
if ($code -eq 1) {
    if ((Read-Host 'Delete this capture''s files now (all parts)? Strongly recommended (Y/N)') -match '^[Yy]') {
        $files | Remove-Item -Force
        Say 'Deleted. Note which check said LEAK (see README.md, Limits).' Yellow
    }
} else {
    if ($code -eq 3) { Say 'This capture is not from a verified client build (UNVERIFIED above): do not use or share it.' Red }
    if ($code -eq 2) { Say 'Some checks never passed (see WAIT lines): the capture may be incomplete.' Yellow }
    if ($code -eq 4) { Say "This capture's client build wasn't checked: the recorder's verified-versions.json couldn't be read (NOLIST above). Get a fresh copy of the recorder, then run check_capture.py on each part; until then don't use or share it." Red }
    Say ''
    Say "Done: capture $name in $logs" Green
    Say 'Keep these files private; check them before you share anything:' Green
    $files | ForEach-Object { Say "  $($_.Name)  ($([math]::Round($_.Length / 1KB)) KB)" }
    if (Test-Path $partsFile) { Say ''; Say 'Parts:'; Get-Content $partsFile -Encoding utf8 | ForEach-Object { Say "  $_" } }
}
Read-Host 'Press Enter to close this window' | Out-Null
