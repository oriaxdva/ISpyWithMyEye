@echo off
rem ============================================================================
rem  ISpy_launcher.bat — пульт управления ISpyWithMyEye v9.5
rem  Ввод цели, профиля, потоков, таймаута -> скан -> отчёты -> просмотр
rem  Требует: python 3.8+, файлы ISpyWithMyEye.py / safety_gate.py рядом
rem ============================================================================
setlocal enabledelayedexpansion
chcp 65001 >nul

title I \ / S \ / P \ / Y  —  launcher

:HEADER
cls
echo.
echo    /___________________________________________/
echo   /   I S P Y   W I T H   M Y   E Y E  v9.5   /
echo  /   аудит устройств в СВОЕЙ частной сети    /
echo /___________________________________________/
echo.
echo   [1] Быстрый профиль   (554/80, быстро)
echo   [2] Полный профиль    (все порты, дольше)
echo   [0] Выход
echo.
choice /c 120 /n /m "  Выбери режим: "
if errorlevel 3 goto :EOF
if errorlevel 2 (set "PROFILE=full") else (set "PROFILE=quick")

:INPUT
cls
echo.
echo   Режим: %PROFILE%
echo   Примеры цели: 192.168.1.5 | 192.168.1.0/24 | 192.168.1.5-192.168.1.20
echo.
set "TARGET="
set /p "TARGET=  Цель: "
if not defined TARGET (echo   [*] Пусто — попробуй ещё раз & timeout /t 2 >nul & goto :INPUT)

set "THREADS=64"
set /p "THREADS_IN=  Потоков [Enter = 64]: "
if defined THREADS_IN set "THREADS=%THREADS_IN%"

set "TIMEOUT=2.0"
set /p "TIMEOUT_IN=  Таймаут, сек [Enter = 2.0]: "
if defined TIMEOUT_IN set "TIMEOUT=%TIMEOUT_IN%"

rem --- временная метка для имён отчётов ---
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "TS=%%i"
if not exist reports mkdir reports
set "JSON=reports\report_%TS%.json"
set "CSV=reports\report_%TS%.csv"
set "DOSSIER=reports\dossier_%TS%.txt"

:RUN
cls
echo.
echo   [*] Цель:      %TARGET%
echo   [*] Профиль:   %PROFILE%   потоков: %THREADS%   таймаут: %TIMEOUT% сек
echo   [*] Отчёты:    %JSON% / %CSV% / %DOSSIER%
echo.
echo   / / / сканирую... не закрывай окно / / /
echo.

python ISpyWithMyEye.py "%TARGET%" "%JSON%" --csv "%CSV%" --dossier "%DOSSIER%" --profile %PROFILE% --threads %THREADS% --timeout %TIMEOUT%

if errorlevel 1 (
    echo.
    echo   [!] Программа завершилась с ошибкой. Возможные причины:
    echo       - неверный формат цели  - цель не частная сеть
    echo       - нет файла ISpyWithMyEye.py или safety_gate.py
    echo.
    choice /c YN /n /m "  Открыть отчёт всё равно? [y/n] "
    if errorlevel 2 goto :AGAIN
    goto :VIEW
)

:VIEW
echo.
echo   [OK] Готово. Отчёты:
echo        %JSON%
echo        %CSV%
echo        %DOSSIER%
echo.
choice /c YN /n /m "  Открыть JSON-отчёт в блокноте? [y/n] "
if errorlevel 2 goto :AGAIN
start notepad "%JSON%"

:AGAIN
echo.
choice /c YN /n /m "  Новый скан? [y/n] "
if errorlevel 2 (
    echo   / / / пока / / /
    timeout /t 2 >nul
    goto :EOF
)
goto :HEADER
