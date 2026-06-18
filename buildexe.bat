@echo off

C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe ^
/platform:x86 ^
/target:exe ^
/optimize ^
/out:%cd%\PakTool.exe ^
%cd%\PakTool.cs