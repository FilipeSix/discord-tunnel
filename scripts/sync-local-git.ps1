param(
    [string]$RepositoryPath = (Split-Path -Parent $PSScriptRoot),
    [string]$ExpectedOrigin = 'https://github.com/FilipeSix/discord-tunnel.git'
)

$ErrorActionPreference = 'Stop'
function Invoke-CheckedGit {
    param([string[]]$Arguments)
    $output = & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git falhou: $($Arguments[0]). Nenhum reset foi executado." }
    return $output
}

Push-Location -LiteralPath $RepositoryPath
try {
    $branch = Invoke-CheckedGit -Arguments @('branch', '--show-current')
    if ($branch -ne 'main') { throw 'Mude para main antes de sincronizar.' }
    $origin = Invoke-CheckedGit -Arguments @('remote', 'get-url', 'origin')
    if ($origin -ne $ExpectedOrigin) { throw 'A origem difere do repositório esperado. Nada foi alterado.' }
    $mergeState = Invoke-CheckedGit -Arguments @('rev-parse', '--git-path', 'MERGE_HEAD')
    if (Test-Path -LiteralPath $mergeState) { throw 'Conclua ou resolva o merge atual antes de sincronizar.' }

    Invoke-CheckedGit -Arguments @('fetch', 'origin', 'main')
    & git merge-base --is-ancestor HEAD origin/main
    if ($LASTEXITCODE -ne 0) { throw 'Há commits locais fora de origin/main. Revise o histórico; nada será descartado.' }
    $status = @(Invoke-CheckedGit -Arguments @('status', '--porcelain'))
    if ($status.Count -eq 0) {
        Invoke-CheckedGit -Arguments @('merge', '--ff-only', 'origin/main')
        Write-Output 'Cópia limpa atualizada por fast-forward.'
        return
    }

    $remote = @{}
    foreach ($line in @(Invoke-CheckedGit -Arguments @('-c', 'core.quotepath=false', 'ls-tree', '-r', '--full-tree', 'origin/main'))) {
        if ($line -notmatch '^\d+ blob ([0-9a-f]{40})\t(.+)$') { throw 'Tipo de arquivo não suportado; sincronização interrompida.' }
        $remote[$Matches[2]] = $Matches[1]
    }
    $local = @(Invoke-CheckedGit -Arguments @('-c', 'core.quotepath=false', 'ls-files', '--cached', '--others', '--exclude-standard'))
    $different = @()
    foreach ($path in $local) {
        if (-not $remote.ContainsKey($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { $different += $path; continue }
        $hash = Invoke-CheckedGit -Arguments @('hash-object', "--path=$path", '--', $path)
        if ($hash -ne $remote[$path]) { $different += $path }
    }
    foreach ($path in $remote.Keys) { if ($path -notin $local) { $different += $path } }
    if ($different.Count -gt 0) {
        Write-Output 'Existem diferenças locais que serão preservadas:'
        $different | Sort-Object -Unique | Write-Output
        throw 'Publique/revise essas diferenças antes de alinhar os metadados. Nenhum arquivo foi substituído.'
    }

    # All working files already match upstream byte-for-byte through Git's
    # filters. Only align HEAD/index; never use --hard or overwrite the files.
    Invoke-CheckedGit -Arguments @('reset', '--mixed', 'origin/main')
    Invoke-CheckedGit -Arguments @('status', '--short', '--branch')
    Write-Output 'HEAD/índice alinhados a origin/main; conteúdo da pasta preservado.'
}
finally { Pop-Location }
