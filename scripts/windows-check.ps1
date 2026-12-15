<#
.SYNOPSIS
Checks the PKCS#11 module on Windows with OpenSC's pkcs11-tool and OpenSSL.

.DESCRIPTION
Drives baohsm_pkcs11.dll with pkcs11-tool.exe against the emulator on a named
pipe, or a board on a COM port, and checks every signature with OpenSSL.

Without -Device, starts the emulator with a new token. With -Device (or
BAOHSM_DEVICE set), uses the board's token, which must be initialised; the user
PIN is read from BAOHSM_PIN or asked for. Keys the check makes are labelled
windows-<run> and destroyed at the end; others are not touched. On a board it
tries no wrong PIN, which would spend one of the five attempts.

Build first: cargo build -p baohsm-pkcs11 -p baohsm-emu

pkcs11-tool.exe is taken from PKCS11_TOOL, else from OpenSC's default place,
where `winget install OpenSC.OpenSC` puts it. OpenSSL is taken from OPENSSL,
else it is the first 3.5 or later, as ML-DSA needs, on PATH or where Git for
Windows or Shining Light's installer puts it.

.EXAMPLE
.\scripts\windows-check.ps1

.EXAMPLE
.\scripts\windows-check.ps1 -Device COM4
#>
#Requires -Version 7.1
param(
    # The board's application port, such as COM4.
    [string]$Device = $env:BAOHSM_DEVICE,
    # The PKCS#11 module. Default: target\debug\baohsm_pkcs11.dll.
    [string]$Module,
    # Override the debug emulator when testing a packaged release.
    [string]$EmulatorPath,
    # Keep the work directory and print its path.
    [switch]$Keep
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
if (-not $Module) {
    $Module = $env:BAOHSM_MODULE ?? (Join-Path $repo 'target\debug\baohsm_pkcs11.dll')
}
$tool = $env:PKCS11_TOOL ?? 'C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe'

# The OpenSSL to check with: OPENSSL if set, else the first of those on PATH,
# Git for Windows' and Shining Light's that is 3.5 or later, as ML-DSA needs.
# A machine can have several, the first on PATH not always the newest.
function Get-OpenSslVersion([string]$Path) {
    $said = & $Path version 2>$null | Out-String
    if ($said -match 'OpenSSL (\d+)\.(\d+)') { [version]"$($Matches[1]).$($Matches[2])" }
}
$openssl = $env:OPENSSL
if (-not $openssl) {
    $candidates = @(
        (Get-Command openssl -All -CommandType Application -ErrorAction SilentlyContinue).Source
        'C:\Program Files\Git\mingw64\bin\openssl.exe'
        'C:\Program Files\Git\usr\bin\openssl.exe'
        'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    $openssl = $candidates | Where-Object { (Get-OpenSslVersion $_) -ge [version]'3.5' } |
        Select-Object -First 1
    if (-not $openssl) {
        Write-Error "no OpenSSL 3.5 or later among: $($candidates -join ', '); set OPENSSL" -ErrorAction Continue
        exit 2
    }
}

function Stop-Usage([string]$Message) {
    Write-Error $Message -ErrorAction Continue
    exit 2
}
if (-not (Test-Path $Module)) { Stop-Usage "no module at ${Module}: build it, or pass -Module" }
if (-not (Test-Path $tool)) { Stop-Usage "no pkcs11-tool at ${tool}: install OpenSC, or set PKCS11_TOOL" }
if (-not (Test-Path $openssl)) { Stop-Usage "no openssl at ${openssl}" }
$Module = (Resolve-Path $Module).Path

$work = Join-Path ([IO.Path]::GetTempPath()) "baohsm-windows.$([IO.Path]::GetRandomFileName())"
New-Item -ItemType Directory $work | Out-Null
$run = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(3)).ToLower()
$prefix = "windows-$run"
$script:passed = 0
$script:failed = 0
$script:log = [Text.StringBuilder]::new()
$made = [Collections.Generic.List[string]]::new()
$emulator = $null
$pin = $null
# The variables this sets, to put back: a script runs in its caller's session.
$saved = @{}
foreach ($name in 'BAOHSM_DEVICE', 'BAOHSM_SOCKET') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}

function Join-Work([string]$Name) { Join-Path $work $Name }

# A key id for this run: its three random bytes, then $Suffix, so no key
# already on a board is named.
function Get-KeyId([string]$Suffix) { "$run$Suffix" }

# Runs a program, keeps what it said for the report, and says whether it
# succeeded.
function Invoke-Logged([string]$Program, [string[]]$Arguments) {
    $said = & $Program @Arguments 2>&1 | Out-String
    [void]$script:log.Append($said)
    $LASTEXITCODE -eq 0
}

# Runs pkcs11-tool logged in as the user, and says whether it succeeded.
function Invoke-P11 {
    Invoke-Logged $tool (@('--module', $Module, '--login', '--pin', $pin) + $args)
}

# Runs pkcs11-tool logged in as the user, and returns what it said.
function Get-P11Output {
    & $tool --module $Module --login --pin $pin @args 2>&1 | Out-String
}

function Invoke-OpenSsl { Invoke-Logged $openssl $args }

function Test-SameBytes([string]$A, [string]$B) {
    [Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($A), [IO.File]::ReadAllBytes($B))
}

function Write-RandomFile([string]$Path, [int]$Length) {
    [IO.File]::WriteAllBytes($Path, [Security.Cryptography.RandomNumberGenerator]::GetBytes($Length))
}

# Runs one check: $Body returns whether it passed.
function Test-Step([string]$What, [scriptblock]$Body) {
    $script:log.Clear() | Out-Null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    try {
        # Its last value: any earlier output must not count as a pass.
        $ok = (& $Body | Select-Object -Last 1) -eq $true
    } catch {
        [void]$script:log.AppendLine($_.ToString())
    }
    $took = [int]$timer.Elapsed.TotalSeconds
    if ($ok) {
        $script:passed++
        "PASS $What ($took s)"
    } else {
        $script:failed++
        "FAIL $What ($took s)"
        $script:log.ToString().TrimEnd() -split "`r?`n" | Select-Object -Last 3 | ForEach-Object { "     $_" }
    }
}

function Write-Section([string]$Title) { "`n== $Title" }

# Reads the public key $Suffix into $Name.der and $Name.pem.
function Read-PublicKey([string]$Suffix, [string]$Name) {
    (Invoke-P11 --read-object --type pubkey --id (Get-KeyId $Suffix) -o (Join-Work "$Name.der")) -and
        (Invoke-OpenSsl pkey -pubin -inform DER -in (Join-Work "$Name.der") -out (Join-Work "$Name.pem"))
}

try {
    # The token.
    if ($Device) {
        $env:BAOHSM_DEVICE = $Device
        $env:BAOHSM_SOCKET = $null
        $pin = $env:BAOHSM_PIN
        if (-not $pin) {
            $pin = Read-Host "user PIN for the board's token" -MaskInput
        }
        $where = "the board at $Device"
    } else {
        if (-not $EmulatorPath) { $EmulatorPath = Join-Path $repo 'target\debug\baohsm-emu.exe' }
        if (-not (Test-Path $emulatorPath)) { Stop-Usage "no emulator at ${emulatorPath}: build it" }
        $env:BAOHSM_DEVICE = $null
        $env:BAOHSM_SOCKET = "\\.\pipe\$prefix"
        $emulator = Start-Process $emulatorPath -PassThru -NoNewWindow `
            -RedirectStandardError (Join-Work 'emu.log')
        Start-Sleep -Milliseconds 500
        $pin = "user-$run"
        $soPin = "officer-$run"
        & $tool --module $Module --init-token --label windows --so-pin $soPin *> $null
        & $tool --module $Module --login --login-type so --so-pin $soPin --init-pin --pin $pin *> $null
        $where = 'the emulator'
    }
    "baohsm Windows check against $where"
    "$openssl`n$(& $openssl version)"

    $plain = Join-Work 'plain.bin'
    $message = Join-Work 'msg.bin'
    $other = Join-Work 'other.bin'
    Write-RandomFile $plain 1000
    Write-RandomFile $message 200
    Write-RandomFile $other 200

    Write-Section 'token'
    Test-Step 'slot and token listed' { Invoke-Logged $tool @('--module', $Module, '-L') }
    Test-Step 'random, 32 bytes' {
        (Invoke-P11 --generate-random 32 -o (Join-Work 'random.bin')) -and
            (Get-Item (Join-Work 'random.bin')).Length -eq 32
    }
    if (-not $Device) {
        # On a board a wrong PIN spends one of its five attempts.
        Test-Step 'wrong PIN refused' {
            (& $tool --module $Module --login --pin "wrong-$run" -O 2>&1 | Out-String) -match 'CKR_PIN_INCORRECT'
        }
    }

    Write-Section 'AES-256-GCM'
    $aes = Get-KeyId a1
    $gcm = @('--mechanism', 'AES-GCM', '--id', $aes, '--iv', '000102030405060708090a0b',
        '--aad', '6261686f736d', '--tag-bits-len', '128')
    $made.Add("secrkey:$aes")
    Test-Step 'key generation' { Invoke-P11 --keygen --key-type AES:32 --label "$prefix-aes" --id $aes }
    Test-Step 'encrypt' { Invoke-P11 --encrypt @gcm -i $plain -o (Join-Work 'cipher.bin') }
    Test-Step 'decrypt gives the plaintext back' {
        (Invoke-P11 --decrypt @gcm -i (Join-Work 'cipher.bin') -o (Join-Work 'back.bin')) -and
            (Test-SameBytes $plain (Join-Work 'back.bin'))
    }
    Test-Step 'altered ciphertext refused' {
        $bytes = [IO.File]::ReadAllBytes((Join-Work 'cipher.bin'))
        $bytes[10] = $bytes[10] -bxor 0xff
        [IO.File]::WriteAllBytes((Join-Work 'bad.bin'), $bytes)
        (Get-P11Output --decrypt @gcm -i (Join-Work 'bad.bin') -o (Join-Work 'bad.out')) -match
            'CKR_ENCRYPTED_DATA_INVALID'
    }

    Write-Section 'ECDSA'
    foreach ($curve in @(@{ Name = 'secp384r1'; Bits = 384; Id = 'b1' }, @{ Name = 'secp521r1'; Bits = 512; Id = 'b2' })) {
        $name = $curve.Name
        $id = Get-KeyId $curve.Id
        $made.Add("privkey:$id"); $made.Add("pubkey:$id")
        Test-Step "$name key generation" {
            Invoke-P11 --keypairgen --key-type "EC:$name" --usage-sign --label "$prefix-$name" --id $id
        }
        Test-Step "$name public key read" { Read-PublicKey $curve.Id $name }
        Test-Step "ECDSA-SHA$($curve.Bits) on $name, verified by OpenSSL" {
            $signature = Join-Work "$name.sig"
            $pem = Join-Work "$name.pem"
            (Invoke-P11 --sign --mechanism "ECDSA-SHA$($curve.Bits)" --id $id --signature-format openssl `
                    -i $message -o $signature) -and
                (Invoke-OpenSsl dgst "-sha$($curve.Bits)" -verify $pem -signature $signature $message) -and
                -not (Invoke-OpenSsl dgst "-sha$($curve.Bits)" -verify $pem -signature $signature $other)
        }
    }

    Write-Section 'RSA'
    foreach ($rsa in @(@{ Bits = 3072; Id = 'c3' }, @{ Bits = 4096; Id = 'c4' })) {
        $bits = $rsa.Bits
        $id = Get-KeyId $rsa.Id
        $pem = Join-Work "rsa$bits.pem"
        $made.Add("privkey:$id"); $made.Add("pubkey:$id")
        Test-Step "RSA-$bits key generation" {
            Invoke-P11 --keypairgen --key-type "rsa:$bits" --usage-sign --usage-decrypt `
                --label "$prefix-rsa$bits" --id $id
        }
        Test-Step "RSA-$bits public key read" { Read-PublicKey $rsa.Id "rsa$bits" }
        Test-Step "RSA-$bits PSS SHA-256, verified by OpenSSL" {
            $signature = Join-Work "rsa$bits.pss"
            (Invoke-P11 --sign --mechanism SHA256-RSA-PKCS-PSS --id $id -i $message -o $signature) -and
                (Invoke-OpenSsl dgst -sha256 -verify $pem -sigopt rsa_padding_mode:pss `
                    -sigopt rsa_pss_saltlen:digest -signature $signature $message)
        }
        Test-Step "RSA-$bits PKCS#1 v1.5 SHA-384, verified by OpenSSL" {
            $signature = Join-Work "rsa$bits.sig"
            (Invoke-P11 --sign --mechanism SHA384-RSA-PKCS --id $id -i $message -o $signature) -and
                (Invoke-OpenSsl dgst -sha384 -verify $pem -signature $signature $message)
        }
        Test-Step "RSA-$bits OAEP SHA-256: OpenSSL encrypts, the token decrypts" {
            $secret = Join-Work 'secret.bin'
            Write-RandomFile $secret 32
            (Invoke-OpenSsl pkeyutl -encrypt -pubin -inkey $pem -pkeyopt rsa_padding_mode:oaep `
                    -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 `
                    -in $secret -out (Join-Work 'secret.enc')) -and
                (Invoke-P11 --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 `
                    --id $id -i (Join-Work 'secret.enc') -o (Join-Work 'secret.out')) -and
                (Test-SameBytes $secret (Join-Work 'secret.out'))
        }
    }

    Write-Section 'Ed25519'
    $ed = Get-KeyId ed
    $made.Add("privkey:$ed"); $made.Add("pubkey:$ed")
    Test-Step 'key generation' {
        Invoke-P11 --keypairgen --key-type EC:edwards25519 --usage-sign --label "$prefix-ed" --id $ed
    }
    Test-Step 'public key read' { Read-PublicKey ed ed }
    Test-Step 'EdDSA, verified by OpenSSL' {
        $signature = Join-Work 'ed.sig'
        $pem = Join-Work 'ed.pem'
        (Invoke-P11 --sign --mechanism EDDSA --id $ed -i $message -o $signature) -and
            (Invoke-OpenSsl pkeyutl -verify -pubin -inkey $pem -rawin -in $message -sigfile $signature) -and
            -not (Invoke-OpenSsl pkeyutl -verify -pubin -inkey $pem -rawin -in $other -sigfile $signature)
    }

    Write-Section 'ML-DSA'
    foreach ($level in @(@{ Set = 44; Id = 'd4' }, @{ Set = 65; Id = 'd6' }, @{ Set = 87; Id = 'd8' })) {
        $set = $level.Set
        $id = Get-KeyId $level.Id
        $made.Add("privkey:$id"); $made.Add("pubkey:$id")
        Test-Step "ML-DSA-$set key generation" {
            Invoke-P11 --keypairgen --key-type "ML-DSA-$set" --label "$prefix-mldsa$set" --id $id
        }
        Test-Step "ML-DSA-$set signature, verified by OpenSSL" {
            $der = Join-Work "mldsa$set.der"
            $signature = Join-Work "mldsa$set.sig"
            (Invoke-P11 --read-object --type pubkey --id $id -o $der) -and
                (Invoke-P11 --sign --mechanism ML-DSA --id $id -i $message -o $signature) -and
                (Invoke-OpenSsl pkeyutl -verify -pubin -keyform DER -inkey $der -rawin `
                    -in $message -sigfile $signature) -and
                -not (Invoke-OpenSsl pkeyutl -verify -pubin -keyform DER -inkey $der -rawin `
                    -in $other -sigfile $signature)
        }
    }

    Write-Section 'objects'
    Test-Step "this run's keys are listed" {
        [regex]::Matches((Get-P11Output --list-objects), "label:\s*$prefix-").Count -ge 10
    }

    "`npassed $script:passed, failed $script:failed"
} finally {
    if ($pin -and $made.Count -gt 0) {
        foreach ($entry in $made) {
            # `type:id`. Destroying a private key takes its public half with
            # it, so some of these find nothing left.
            $type, $id = $entry -split ':', 2
            & $tool --module $Module --login --pin $pin --delete-object --type $type --id $id *> $null
        }
        $left = [regex]::Matches((Get-P11Output --list-objects), "label:\s*$prefix-").Count
        "cleanup: $left of this run's objects left on the token"
    }
    if ($emulator) { Stop-Process -Id $emulator.Id -ErrorAction SilentlyContinue }
    foreach ($name in $saved.Keys) {
        [Environment]::SetEnvironmentVariable($name, $saved[$name])
    }
    if ($Keep) { "work directory: $work" } else { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}

exit ([int]($script:failed -gt 0))
