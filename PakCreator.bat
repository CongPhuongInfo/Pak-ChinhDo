@echo off

::"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress
::"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress --header-only-encrypt --password 20210112taozhi
"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress --encrypt --password 20210112taozhi

pause >nul
