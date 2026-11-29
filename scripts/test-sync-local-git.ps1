$ErrorActionPreference = 'Stop'
$syncScript = Join-Path $PSScriptRoot 'sync-local-git.ps1'
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$fixture = [IO.Path]::GetFullPath((Join-Path $tempBase ('discord-tunnel-git-sync-' + [guid]::NewGuid().ToString('N'))))
New-Item -ItemType Directory -Path $fixture | Out-Null
function Run-Git {
    param([string[]]$Arguments)
    $output = & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Fixture Git failed: $($Arguments[0])" }
    return $output
}
function Write-FixtureFile {
    param([string]$Path, [string]$Content)
    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($false))
}
Push-Location -LiteralPath $fixture
try {
    $remote = Join-Path $fixture 'remote.git'
    $writer = Join-Path $fixture 'writer'
    $copy = Join-Path $fixture 'copy'
    Run-Git -Arguments @('init', '--bare', $remote) | Out-Null
    Run-Git -Arguments @('-C', $remote, 'symbolic-ref', 'HEAD', 'refs/heads/main')
    Run-Git -Arguments @('init', '-b', 'main', $writer) | Out-Null
    Run-Git -Arguments @('-C', $writer, 'config', 'user.name', 'Fixture')
    Run-Git -Arguments @('-C', $writer, 'config', 'user.email', 'fixture@example.invalid')
    Run-Git -Arguments @('-C', $writer, 'remote', 'add', 'origin', $remote)
    Write-FixtureFile (Join-Path $writer 'tracked.txt') 'initial'
    Run-Git -Arguments @('-C', $writer, 'add', '.')
    Run-Git -Arguments @('-C', $writer, 'commit', '-m', 'initial') | Out-Null
    Run-Git -Arguments @('-C', $writer, 'push', '-u', 'origin', 'main')
    Run-Git -Arguments @('clone', '--local', $remote, $copy)
    Run-Git -Arguments @('-C', $copy, 'remote', 'set-url', 'origin', $remote)
    Write-FixtureFile (Join-Path $writer 'tracked.txt') 'updated upstream'
    Run-Git -Arguments @('-C', $writer, 'commit', '-am', 'clean fast forward') | Out-Null
    Run-Git -Arguments @('-C', $writer, 'push')
    & $syncScript -RepositoryPath $copy -ExpectedOrigin $remote
    if ([IO.File]::ReadAllText((Join-Path $copy 'tracked.txt')) -ne 'updated upstream') { throw 'Clean fast-forward failed.' }

    Write-FixtureFile (Join-Path $writer 'tracked.txt') 'same local and remote'
    Write-FixtureFile (Join-Path $writer 'new.txt') 'new file'
    Copy-Item -LiteralPath (Join-Path $writer 'tracked.txt') -Destination (Join-Path $copy 'tracked.txt')
    Copy-Item -LiteralPath (Join-Path $writer 'new.txt') -Destination (Join-Path $copy 'new.txt')
    Run-Git -Arguments @('-C', $writer, 'add', '.')
    Run-Git -Arguments @('-C', $writer, 'commit', '-m', 'matching working files') | Out-Null
    Run-Git -Arguments @('-C', $writer, 'push')
    & $syncScript -RepositoryPath $copy -ExpectedOrigin $remote
    if (@(Run-Git -Arguments @('-C', $copy, 'status', '--porcelain')).Count -ne 0) { throw 'Matching working tree was not synchronized.' }

    $before = Run-Git -Arguments @('-C', $copy, 'rev-parse', 'HEAD')
    Write-FixtureFile (Join-Path $copy 'tracked.txt') 'unpublished local work'
    Write-FixtureFile (Join-Path $writer 'tracked.txt') 'different upstream work'
    Run-Git -Arguments @('-C', $writer, 'commit', '-am', 'different upstream') | Out-Null
    Run-Git -Arguments @('-C', $writer, 'push')
    $rejected = $false
    try { & $syncScript -RepositoryPath $copy -ExpectedOrigin $remote } catch { $rejected = $true }
    if (-not $rejected) { throw 'Unpublished edits should block metadata reset.' }
    if ([IO.File]::ReadAllText((Join-Path $copy 'tracked.txt')) -ne 'unpublished local work') { throw 'Local content was overwritten.' }
    if ((Run-Git -Arguments @('-C', $copy, 'rev-parse', 'HEAD')) -ne $before) { throw 'Local HEAD moved despite unpublished differences.' }
    Write-Output 'Git sync: clean fast-forward, matching dirty tree and preservation of unpublished edits passed.'
}
finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $fixture).Path
    if ($resolved -eq $fixture -and $resolved.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
