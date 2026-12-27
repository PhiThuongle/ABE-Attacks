@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"

rem ======================================================================
rem  Chay thu nghiem tan cong cau ket thuoc tinh (Muc 3 cua bai bao)
rem    Le, Le, Trinh - Several Attacks on ABE Schemes, 2025
rem
rem  Cach 1 - menu:   nhap dup file nay
rem  Cach 2 - tham so: chay_ABE.bat [so_lan]
rem    Vi du: chay_ABE.bat 5000
rem  Ket qua: %~dp0ket_qua\<ngay_gio>\
rem ======================================================================

set "INTERACTIVE=1"
if not "%~1"=="" (
    set "INTERACTIVE=0"
    set "RUNS=%~1"
    goto :run
)

:menu
set "RUNS="
set "STAMP="
cls
echo ==============================================================
echo   TAN CONG CAU KET THUOC TINH tren CP-ABE (ECC) - Muc 3
echo ==============================================================
echo   Dung 3 tan cong len cac he ma hoa Ding [5], Wang [6], Sowjanya [7].
echo   Moi lan chay kiem tra khoa gia mao co trung khoa hop le khong.
echo.
echo   1. Chay thu nghiem
echo   0. Thoat
echo.
set "C="
set /p "C=Chon (1, 0): "
if "%C%"=="0" exit /b 0
if not "%C%"=="1" goto :menu

echo.
set /p "RUNS=So lan chay moi he ma hoa [Enter = 1000]: "
if "%RUNS%"=="" set "RUNS=1000"

:run
if "%RUNS%"=="" set "RUNS=1000"
for /f %%t in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss" 2^>nul') do set "STAMP=%%t"
if not defined STAMP set "STAMP=run_%RANDOM%"
set "OUT=%~dp0ket_qua\%STAMP%"
mkdir "%OUT%" >nul 2>&1

echo.
echo Thu muc ket qua: %OUT%
echo Dang ghi cau hinh may...
call :system_info "%OUT%\cau_hinh_may.txt"

> "%OUT%\tham_so.txt" echo Tan cong cau ket thuoc tinh (Muc 3)   So lan chay moi he ma hoa: %RUNS%

echo.
set "ERR=0"
"%~dp0bin\abe_attacks.exe" %RUNS% "%OUT%\abe_attacks_results.csv"
if errorlevel 1 set "ERR=1"

echo.
echo ==============================================================
if "%ERR%"=="0" echo  XONG. Ket qua nam trong:
if not "%ERR%"=="0" echo  CO LOI - xem thong bao o tren. Ket qua neu co nam trong:
echo  %OUT%
echo    abe_attacks_results.csv          so lieu + cau hinh may
echo    abe_attacks_results_report.txt   bao cao
echo    cau_hinh_may.txt                 cau hinh chi tiet (Windows)
echo ==============================================================
if "%INTERACTIVE%"=="1" (
    pause
    goto :menu
)
exit /b %ERR%

:system_info
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
 "$ErrorActionPreference='SilentlyContinue';" ^
 "$c=Get-CimInstance Win32_Processor; $s=Get-CimInstance Win32_ComputerSystem; $o=Get-CimInstance Win32_OperatingSystem; $m=Get-CimInstance Win32_PhysicalMemory; $b=Get-CimInstance Win32_BaseBoard;" ^
 "'Thoi gian       : ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss');" ^
 "'Ten may         : ' + $env:COMPUTERNAME;" ^
 "'Hang / Model    : ' + $s.Manufacturer + ' ' + $s.Model;" ^
 "'Mainboard       : ' + $b.Manufacturer + ' ' + $b.Product;" ^
 "'CPU             : ' + (($c | ForEach-Object { $_.Name.Trim() }) -join '; ');" ^
 "'So nhan / luong : ' + (($c | Measure-Object NumberOfCores -Sum).Sum) + ' nhan, ' + (($c | Measure-Object NumberOfLogicalProcessors -Sum).Sum) + ' luong';" ^
 "'Xung nhip       : ' + (($c | Select-Object -First 1).MaxClockSpeed) + ' MHz (max), hien tai ' + (($c | Select-Object -First 1).CurrentClockSpeed) + ' MHz';" ^
 "'L2 / L3 cache   : ' + (($c | Select-Object -First 1).L2CacheSize) + ' KB / ' + (($c | Select-Object -First 1).L3CacheSize) + ' KB';" ^
 "'RAM             : ' + [math]::Round($s.TotalPhysicalMemory/1GB,1) + ' GB (' + (($m | ForEach-Object { [string][math]::Round($_.Capacity/1GB) + 'GB@' + $_.ConfiguredClockSpeed + 'MHz' }) -join ', ') + ')';" ^
 "'He dieu hanh    : ' + $o.Caption + ' ' + $o.OSArchitecture + ' (version ' + $o.Version + ', build ' + $o.BuildNumber + ')';" ^
 "'Power plan      : ' + ((powercfg /getactivescheme) -replace '^.*\((.*)\).*$','$1');" ^
 "'Nguon dien      : ' + $(if ((Get-CimInstance Win32_Battery) -eq $null) { 'khong co pin (may ban)' } elseif ((Get-CimInstance Win32_Battery).BatteryStatus -eq 2) { 'dang cam sac' } else { 'dang dung pin' })" ^
 > "%~1" 2>nul
if not exist "%~1" echo (Khong lay duoc cau hinh bang PowerShell - xem phan cau hinh trong *_report.txt) > "%~1"
type "%~1"
exit /b 0
