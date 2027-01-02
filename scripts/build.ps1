param(
    [string]$GoExecutable = 'go',
    [string]$CxxExecutable = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$output = Join-Path $root 'build\bin'
New-Item -ItemType Directory -Path $output -Force | Out-Null

Push-Location (Join-Path $root 'helper')
try {
    & $GoExecutable test ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go helper tests failed.' }
    & $GoExecutable vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go helper vet failed.' }
    & $GoExecutable build -trimpath -o (Join-Path $output 'piv-age-helper.exe') ./cmd/piv-age-helper
    if ($LASTEXITCODE -ne 0) { throw 'Go helper compilation failed.' }
} finally {
    Pop-Location
}

if ($CxxExecutable) {
    $source = Join-Path $root 'provider'
    $args = @('-std=c++20', '-O2', '-Wall', '-Wextra', '-Wpedantic', '-shared', '-static',
        (Join-Path $source 'provider.cpp'), (Join-Path $source 'helper_process.cpp'),
        (Join-Path $source 'json.cpp'), (Join-Path $source 'pin_channel.cpp'), (Join-Path $source 'provider.def'),
        '-o', (Join-Path $output 'piv-age-pkcs11.dll'))
    & $CxxExecutable @args
    if ($LASTEXITCODE -ne 0) { throw 'PKCS#11 provider compilation failed.' }
} else {
    $cmakeBuild = Join-Path $root 'build\native'
    cmake -S $root -B $cmakeBuild -DBUILD_TESTING=ON
    if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
    cmake --build $cmakeBuild --config Release
    if ($LASTEXITCODE -ne 0) { throw 'PKCS#11 provider compilation failed.' }
    ctest --test-dir $cmakeBuild -C Release --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'PKCS#11 provider tests failed.' }
    $dll = Join-Path $cmakeBuild 'provider\Release\piv-age-pkcs11.dll'
    if (-not (Test-Path -LiteralPath $dll)) { $dll = Join-Path $cmakeBuild 'provider\piv-age-pkcs11.dll' }
    Copy-Item -LiteralPath $dll -Destination $output
}

Write-Output ('Built connector files in ' + $output)
