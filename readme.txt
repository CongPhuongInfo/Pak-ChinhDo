
PakTool CommandLine :

=== PACK =====================
- Chỉ nén không mã hoá 

"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress

- Chỉ mã hoá Header và nén

"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress --header-only-encrypt --password 20210112taozhi

- Chỉ mã hoá vùng Data và nén

"%cd%\PakTool.exe" pack  "%cd%\_input" "%cd%\_output\help.pak" --compress --encrypt --password 20210112taozhi


=== LIST =====================

- Chỉ xem danh sách tệp tin 

"%cd%\PakTool.exe" list "%cd%\_output\help.pak" 20210112taozhi


=== UNPACK ====================

- Giải nén tệp tin bao gồm mã hoá data hoặc header hoặc nén .

"%cd%\PakTool.exe" unpack "%cd%\data\help.pak" "%cd%\_input" 20210112taozhi