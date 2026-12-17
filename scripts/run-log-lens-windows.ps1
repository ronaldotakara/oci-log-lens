<#
.SYNOPSIS
Descobre e coleta logs OCI no Windows sem gravar dados reais no repositorio.

- Pede o OCID do compartimento localmente e nao o grava em historico.
- Descobre log groups/logs habilitados no compartimento.
- Coleta somente WAF, Load Balancer e VCN Flow por padrao.
- Salva eventos, dashboard e resumo em $HOME\oci-log-lens-data,
  fora do repositorio e do OneDrive.

Uso, a partir da raiz do repositorio oci-log-lens:
  powershell -ExecutionPolicy Bypass -File .\scripts\run-log-lens-windows.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\run-log-lens-windows.ps1 -DiscoverOnly
  powershell -ExecutionPolicy Bypass -File .\scripts\run-log-lens-windows.ps1 -WafOnly
#>

[CmdletBinding()]
param(
    [string]$Profile = "DEFAULT",
    [int]$WindowMinutes = 15,
    [string]$OutputDir = (Join-Path $HOME "oci-log-lens-data"),
    [switch]$DiscoverOnly,
    [switch]$IncludeOther,
    [switch]$WafOnly,
    [int]$SourceIndex = 0,
    [switch]$ChooseSource,
    [int]$MaxEvents = 50000,
    [int]$SampleEvery = 1
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$OutputDirFull = [System.IO.Path]::GetFullPath($OutputDir)

if ($OutputDirFull -like "*OneDrive*") {
    throw "Pasta de saida dentro do OneDrive. Escolha uma pasta local fora do OneDrive com -OutputDir."
}
if ($OutputDirFull.StartsWith($RepoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Pasta de saida dentro do repositorio. Escolha uma pasta local separada com -OutputDir."
}

if (Get-Command py -ErrorAction SilentlyContinue) {
    $PythonExe = "py"
    $PythonArgs = @("-3")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonExe = "python"
    $PythonArgs = @()
} else {
    throw "Python nao encontrado. Instale Python 3.11 ou superior."
}

& $PythonExe @PythonArgs --version
if ($LASTEXITCODE -ne 0) { throw "Python nao executou corretamente." }

$OciConfig = Join-Path $HOME ".oci\config"
if (-not (Test-Path -LiteralPath $OciConfig)) {
    throw "Arquivo $OciConfig nao encontrado. Configure o acesso OCI pelo metodo permitido pela empresa."
}
Write-Host "Configuracao OCI encontrada (conteudo nao exibido). Perfil: $Profile"

$oldErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $PythonExe @PythonArgs -c "import oci" 2>$null
$sdkExitCode = $LASTEXITCODE
$ErrorActionPreference = $oldErrorActionPreference
if ($sdkExitCode -ne 0) {
    $answer = Read-Host "OCI SDK nao instalado. Instalar agora? [s/N]"
    if ($answer -notmatch "^[sS]$") {
        throw "Instalacao cancelada. Rode: py -3 -m pip install oci"
    }
    & $PythonExe @PythonArgs -m pip install oci
    if ($LASTEXITCODE -ne 0) { throw "Falha ao instalar o OCI SDK." }
}

Write-Host ""
Write-Host "Antes de continuar, confirme:"
Write-Host "1. Voce tem autorizacao para ler logs deste ambiente."
Write-Host "2. O OCID e do compartimento que contem os logs."
Write-Host "3. A coleta e somente leitura e os dados ficam fora do OneDrive."
$confirmation = Read-Host "Digite LOGS para continuar"
if ($confirmation -ne "LOGS") {
    throw "Execucao cancelada."
}

$compartmentId = Read-Host "Cole o OCID do compartimento (ele nao sera salvo no historico)"
if ([string]::IsNullOrWhiteSpace($compartmentId)) {
    throw "OCID vazio."
}

$collectorArgs = @(
    "-m", "oci_log_lens.collector",
    "--profile", $Profile,
    "--window-minutes", $WindowMinutes,
    "--output-dir", $OutputDirFull
)
if ($DiscoverOnly) { $collectorArgs += "--discover-only" }
if ($IncludeOther) { $collectorArgs += "--include-other" }
if ($WafOnly) { $collectorArgs += @("--source-type", "waf") }
if ($SourceIndex -gt 0) { $collectorArgs += @("--source-index", $SourceIndex) }
if ($ChooseSource) { $collectorArgs += "--choose-source" }
$collectorArgs += @("--max-events", $MaxEvents)
if ($SampleEvery -gt 1) { $collectorArgs += @("--sample-every", $SampleEvery) }

$oldPythonPath = $env:PYTHONPATH
$oldCompartment = $env:OCI_LOG_LENS_COMPARTMENT_ID
try {
    $env:PYTHONPATH = Join-Path $RepoRoot "src"
    $env:OCI_LOG_LENS_COMPARTMENT_ID = $compartmentId.Trim()
    & $PythonExe @PythonArgs @collectorArgs
    if ($LASTEXITCODE -ne 0) {
        throw "A descoberta/coleta falhou. Envie apenas o erro sem OCIDs, nomes, IPs ou namespace."
    }
}
finally {
    $env:PYTHONPATH = $oldPythonPath
    $env:OCI_LOG_LENS_COMPARTMENT_ID = $oldCompartment
    $compartmentId = $null
}

Write-Host ""
Write-Host "Para continuar a conversa, envie somente contagens por tipo de log"
Write-Host "e, se coletar, eventos, suspeitos, bloqueios, erros e portas altas."
