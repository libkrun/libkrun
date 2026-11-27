# Windows counterpart of tests/run.sh: cross-builds the Linux guest agent,
# then builds and runs the statically linked test runner against the WHP
# backend. The only external binary is the ABI 6 libkrunfw.dll passed with
# -FirmwarePath; libkrun itself is linked into the runner by cargo.
#
# Requires Windows Hypervisor Platform, the MSVC toolchain and LLVM (clang
# and ld.lld for the musl cross-link, libclang.dll for bindgen). See
# tests/README.md for the full instructions.

param(
    [Parameter(Mandatory = $true)]
    [string]$FirmwarePath,

    [string]$TestCase = 'tsi-whp-*',

    # Arguments forwarded to the runner, e.g. --keep-all or --base-dir.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RunnerArgs
)

$ErrorActionPreference = 'Stop'

$firmware = Get-Item -LiteralPath $FirmwarePath
if ($firmware.PSIsContainer -or $firmware.Name -ne 'libkrunfw.dll') {
    throw 'Specify the ABI 6 libkrunfw.dll file with -FirmwarePath.'
}

$testPath = $env:Path
if (-not (Get-Command clang -CommandType Application -ErrorAction SilentlyContinue)) {
    $llvmBin = Join-Path $env:ProgramFiles 'LLVM\bin'
    if (-not (Test-Path -LiteralPath (Join-Path $llvmBin 'clang.exe') -PathType Leaf)) {
        throw 'Clang was not found. Add the LLVM bin directory to PATH.'
    }
    $testPath = "$llvmBin;$testPath"
}

$testEnvironment = @{
    # The firmware directory leads PATH so libkrun's LoadLibrary("libkrunfw.dll")
    # basename lookup resolves to the selected firmware.
    Path = "$($firmware.Directory.FullName);$testPath"
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = 'clang'
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = '-C link-arg=-target -C link-arg=x86_64-linux-gnu -C link-arg=-fuse-ld=lld'
    KRUN_TEST_LIBKRUNFW_PATH = $firmware.FullName
}
$originalEnvironment = @{
    KRUN_TEST_GUEST_AGENT_PATH = $env:KRUN_TEST_GUEST_AGENT_PATH
}
foreach ($name in $testEnvironment.Keys) {
    $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
}

Push-Location $PSScriptRoot
try {
    foreach ($name in $testEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $testEnvironment[$name])
    }
    $guestAgent = cargo build --locked -p guest-agent --target x86_64-unknown-linux-musl --message-format=json-render-diagnostics |
        ForEach-Object { ConvertFrom-Json -InputObject $_ } |
        Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'guest-agent' -and $_.executable } |
        Select-Object -Last 1 -ExpandProperty executable
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    if (-not $guestAgent) {
        throw 'Cargo did not report a guest-agent executable.'
    }
    $env:KRUN_TEST_GUEST_AGENT_PATH = $guestAgent
    cargo run --locked -p runner -- test --test-case $TestCase @RunnerArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
    foreach ($name in $originalEnvironment.Keys) {
        $value = $originalEnvironment[$name]
        if ($null -eq $value) {
            Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($name, $value)
        }
    }
}
