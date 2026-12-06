param(
    [string]$Sdk = $env:ANDROID_SDK_ROOT,
    [string]$Image = 'system-images\android-36.1\google_apis_playstore\x86_64',
    [ValidateRange(5554,5680)][int]$Port = 5580
)
$ErrorActionPreference = 'Stop'
if (-not $Sdk) { $Sdk = $env:ANDROID_HOME }
if (-not $Sdk) { throw 'Set ANDROID_SDK_ROOT or pass -Sdk.' }
if ($Port % 2) { throw 'Emulator console port must be even.' }
$labRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\build\android-lab'))
$avdRoot = Join-Path $labRoot 'avd'
$avdPath = Join-Path $avdRoot 'catprotect.avd'
$imagePath = Join-Path $Sdk $Image
if (-not (Test-Path -LiteralPath (Join-Path $imagePath 'system.img'))) {
    throw "Install the selected system image using Android Studio first: $imagePath"
}
$adb = Join-Path $Sdk 'platform-tools\adb.exe'
$emulator = Join-Path $Sdk 'emulator\emulator.exe'
$state = & $adb -s "emulator-$Port" get-state 2>$null
if ($state -eq 'device') { Write-Output "Test emulator already running: emulator-$Port"; exit 0 }
New-Item -ItemType Directory -Force -Path $avdPath | Out-Null
@"
avd.ini.encoding=UTF-8
path=$avdPath
target=android-36.1
"@ | Set-Content -Encoding ascii (Join-Path $avdRoot 'catprotect.ini')
@"
AvdId=catprotect
avd.ini.displayname=CatProtect Native Test
abi.type=x86_64
hw.cpu.arch=x86_64
hw.cpu.ncore=2
hw.ramSize=2048
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
hw.keyboard=yes
hw.gpu.enabled=yes
hw.gpu.mode=swiftshader
image.sysdir.1=$imagePath\
tag.id=google_apis_playstore
disk.dataPartition.size=2G
fastboot.forceColdBoot=yes
"@ | Set-Content -Encoding ascii (Join-Path $avdPath 'config.ini')
$previousAvdHome = $env:ANDROID_AVD_HOME
try {
    $env:ANDROID_AVD_HOME = $avdRoot
    $process = Start-Process -FilePath $emulator -WindowStyle Hidden -PassThru `
        -ArgumentList @('-avd','catprotect','-no-window','-no-audio','-no-snapshot',
                        '-gpu','swiftshader','-port',"$Port") `
        -RedirectStandardOutput (Join-Path $labRoot 'emulator.stdout.log') `
        -RedirectStandardError (Join-Path $labRoot 'emulator.stderr.log')
    Write-Output "Started test emulator PID=$($process.Id), serial=emulator-$Port"
    Write-Output 'Wait for adb shell getprop sys.boot_completed to return 1 before testing.'
} finally { $env:ANDROID_AVD_HOME = $previousAvdHome }
