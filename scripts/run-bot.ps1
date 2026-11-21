param(
    [switch]$Echo,
    [ValidateRange(0, 86400)][int]$DurationSeconds = 0,
    [ValidateRange(0, 2147483647)][int]$MaxReplies = 0,
    [string]$EnvFile = '',
    [string]$StopFile = '',
    [string]$StateDir = '',
    [ValidateRange(0, 86400)][int]$ReconnectAfterSeconds = 0,
    [switch]$DiscardUnknown
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
if ($EnvFile.Length -eq 0) { $EnvFile = Join-Path $projectRoot 'out/bot-test.env' }
if (-not $Echo -and $MaxReplies -ne 0) { throw '-MaxReplies requires -Echo' }
$names = @('ZMTPROTO_API_ID', 'ZMTPROTO_API_HASH', 'ZMTPROTO_BOT_TOKEN', 'ZMTPROTO_DC', 'ZMTPROTO_ALLOWED_USER_ID', 'ZMTPROTO_STATE_DIR')
$previous = @{}
foreach ($name in $names) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$exitCode = 1
Push-Location -LiteralPath $projectRoot
try {
    foreach ($line in Get-Content -LiteralPath $EnvFile -Encoding utf8) {
        if ($line -notmatch '^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$') { continue }
        $name = $matches[1]
        if ($name -notin $names) { continue }
        $value = $matches[2]
        if ($value.Length -ge 2 -and (($value.StartsWith('"') -and $value.EndsWith('"')) -or ($value.StartsWith("'") -and $value.EndsWith("'")))) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
    $botArgs = @('--listen')
    if ($Echo) { $botArgs = @('--echo') }
    if ($DurationSeconds -gt 0) { $botArgs += @('--duration', [string]$DurationSeconds) }
    if ($MaxReplies -gt 0) { $botArgs += @('--max-replies', [string]$MaxReplies) }
    if ($StopFile.Length -gt 0) { $botArgs += @('--stop-file', $StopFile) }
    if ($StateDir.Length -eq 0) { $StateDir = [Environment]::GetEnvironmentVariable('ZMTPROTO_STATE_DIR', 'Process') }
    if ([string]::IsNullOrWhiteSpace($StateDir)) {
        $token = [Environment]::GetEnvironmentVariable('ZMTPROTO_BOT_TOKEN', 'Process')
        if ($token -notmatch '^(\d+):') { throw 'Missing or invalid Bot credentials' }
        $botId = $matches[1]
        $mode = if ($Echo) { 'echo' } else { 'listen' }
        $StateDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) "zmtproto\$botId\$mode"
    }
    $botArgs += @('--state-dir', $StateDir)
    if ($ReconnectAfterSeconds -gt 0) { $botArgs += @('--reconnect-after', [string]$ReconnectAfterSeconds) }
    if ($DiscardUnknown) { $botArgs += '--discard-unknown' }
    & zig build run-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe --cache-dir out/bot/cache -- @botArgs
    $exitCode = $LASTEXITCODE
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process') }
    Pop-Location
}
exit $exitCode
