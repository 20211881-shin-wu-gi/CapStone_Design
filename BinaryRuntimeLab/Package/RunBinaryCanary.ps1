param(
    [string]$DllPath,
    [string]$EvidencePath
)

$ErrorActionPreference = "Stop"

$directory = Split-Path -Path $EvidencePath -Parent

New-Item -ItemType Directory -Path $directory -Force |
    Out-Null

$logPath = Join-Path $directory "custom-action.log"

function Write-CanaryLog {
    param([string]$Message)

    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff') $Message"

    [IO.File]::AppendAllText(
        $logPath,
        $line + [Environment]::NewLine,
        [Text.UTF8Encoding]::new($false)
    )
}

try {
    Write-CanaryLog "STEP 1: Script started"

    # 현재 Windows 계정의 SID 확인
    $identity = & "$env:WINDIR\System32\whoami.exe" /user /fo csv /nh

    $identityText = $identity -join "`n"

    if ($identityText -notmatch "S-1-5-18") {
        throw "SYSTEM SID verification failed: $identityText"
    }

    $identityPath = Join-Path $directory "system-identity.txt"

    [IO.File]::WriteAllText(
        $identityPath,
        $identityText,
        [Text.UTF8Encoding]::new($false)
    )

    Write-CanaryLog "STEP 2: SYSTEM SID verified"

    # DLL 파일 확인
    if (!(Test-Path -LiteralPath $DllPath)) {
        throw "DLL not found: $DllPath"
    }

    $dllHash = (Get-FileHash $DllPath -Algorithm SHA256).Hash

    Write-CanaryLog "STEP 3: DLL found"
    Write-CanaryLog "DLL SHA256: $dllHash"

    # DLL 로드
    $assembly = [Reflection.Assembly]::LoadFrom($DllPath)

    Write-CanaryLog "STEP 4: Assembly loaded"

    $type = $assembly.GetType("BinaryCanary.BinaryCanaryEntry")

    if ($null -eq $type) {
        throw "BinaryCanaryEntry type not found"
    }

    $method = $type.GetMethod("Run")

    if ($null -eq $method) {
        throw "Run method not found"
    }

    # DLL 실행
    $arguments = New-Object object[] 1
    $arguments[0] = [string]$EvidencePath

    $result = $method.Invoke(
        [object]$null,
        [object[]]$arguments
    )

    Write-CanaryLog "STEP 5: DLL method invoked"

    # 실행 결과 확인
    $evidence = $result | ConvertFrom-Json

    if (!$evidence.Executed) {
        throw "DLL execution evidence invalid"
    }

    if (!$evidence.IsSystem) {
        throw "DLL execution was not SYSTEM"
    }

    if ($evidence.AssemblySha256 -ne $dllHash) {
        throw "DLL SHA256 mismatch"
    }

    Write-CanaryLog "STEP 6: JSON evidence verified"
    Write-CanaryLog "SYSTEM DLL execution successful"

    Write-Host "[PASS] SYSTEM SID"
    Write-Host "[PASS] DLL loaded"
    Write-Host "[PASS] DLL executed"
    Write-Host "[PASS] JSON evidence verified"

    exit 0
}
catch {
    $errorMessage = $_.Exception.ToString()

    Write-CanaryLog "FAILED: $errorMessage"

    Write-Error $errorMessage

    exit 1
}