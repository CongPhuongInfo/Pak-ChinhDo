/*
 * PakTool.cs - XPAK Pack/Unpack Tool
 * Tuong thich: .NET 4.x / C# 5 (csc.exe 4.8)
 *
 * Bien dich:
 *   csc.exe PakTool.cs /out:PakTool.exe
 *
 * Su dung:
 *   PakTool.exe list   <file.pak> [password]
 *   PakTool.exe unpack <file.pak> [output_dir] [password]
 *   PakTool.exe pack   <input_dir> <output.pak> [--compress] [--encrypt] [--header-only-encrypt] [--password <pass>]
 */

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace PakTool
{
    // =========================================================
    //  Structs
    // =========================================================

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct PackHeader
    {
        public uint Magic;
        public uint Version;
        public int  FileNum;
        public int  HeaderSize;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct FileInfo1
    {
        public uint FileID;
        public uint FileOffset;
        public uint Size;
        public uint InterspaceSize;
        public uint CRC;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct FileSizeInfo
    {
        public uint Version;
        public uint Flags;
        public uint UncompressedSize;
        public uint CRC;
    }

    // =========================================================
    //  CRC-32
    // =========================================================
    static class Crc32
    {
        static readonly uint[] Table = BuildTable();

        static uint[] BuildTable()
        {
            var t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int j = 0; j < 8; j++)
                    c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                t[i] = c;
            }
            return t;
        }

        public static uint Compute(byte[] data, int offset, int len, uint prev)
        {
            uint crc = prev;
            for (int i = offset; i < offset + len; i++)
                crc = Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
            return crc ^ 0xFFFFFFFFu;
        }

        public static uint Compute(byte[] data)
        {
            return Compute(data, 0, data.Length, 0xFFFFFFFFu);
        }
    }

    // =========================================================
    //  Crypto: Triple-DES EDE, ECB, no padding
    //  Key: MD5(password) -> k1=md5[0..7], k2=md5[8..15], k3=md5[4..11]
    // =========================================================
    // =========================================================
    //  Custom DES - port truc tiep tu mydes.cpp + PackAggregate.cpp
    //  Dung 2 bo S-P table khac nhau cho data va header (dac thu game)
    // =========================================================
    static class CustomDES
    {
        // --- S-P table cho FILE DATA (Data_DES_SPtrans trong PackAggregate.cpp) ---
        static readonly uint[][] DataSP = new uint[8][]
        {
            new uint[64] { // nibble 0
                0x02080800,0x00080000,0x02000002,0x02080802,0x02000000,0x00080802,0x00080002,0x02000002,
                0x00080802,0x02080800,0x02080000,0x00000802,0x02000802,0x02000000,0x00000000,0x00080002,
                0x00080000,0x00000002,0x02000800,0x00080800,0x02080802,0x02080000,0x00000802,0x02000800,
                0x00000002,0x00000800,0x00080800,0x02080002,0x00000800,0x02000802,0x02080002,0x00000000,
                0x00000000,0x02080802,0x02000800,0x00080002,0x02080800,0x00080000,0x00000802,0x02000800,
                0x02080002,0x00000800,0x00080800,0x02000002,0x00080802,0x00000002,0x02000002,0x02080000,
                0x02080802,0x00080800,0x02080000,0x02000802,0x02000000,0x00000802,0x00080002,0x00000000,
                0x00080000,0x02000000,0x02000802,0x02080800,0x00000002,0x02080002,0x00000800,0x00080802,
            },
            new uint[64] { // nibble 1
                0x40108010,0x00000000,0x00108000,0x40100000,0x40000010,0x00008010,0x40008000,0x00108000,
                0x00008000,0x40100010,0x00000010,0x40008000,0x00100010,0x40108000,0x40100000,0x00000010,
                0x00100000,0x40008010,0x40100010,0x00008000,0x00108010,0x40000000,0x00000000,0x00100010,
                0x40008010,0x00108010,0x40108000,0x40000010,0x40000000,0x00100000,0x00008010,0x40108010,
                0x00100010,0x40108000,0x40008000,0x00108010,0x40108010,0x00100010,0x40000010,0x00000000,
                0x40000000,0x00008010,0x00100000,0x40100010,0x00008000,0x40000000,0x00108010,0x40008010,
                0x40108000,0x00008000,0x00000000,0x40000010,0x00000010,0x40108010,0x00108000,0x40100000,
                0x40100010,0x00100000,0x00008010,0x40008000,0x40008010,0x00000010,0x40100000,0x00108000,
            },
            new uint[64] { // nibble 2
                0x04000001,0x04040100,0x00000100,0x04000101,0x00040001,0x04000000,0x04000101,0x00040100,
                0x04000100,0x00040000,0x04040000,0x00000001,0x04040101,0x00000101,0x00000001,0x04040001,
                0x00000000,0x00040001,0x04040100,0x00000100,0x00000101,0x04040101,0x00040000,0x04000001,
                0x04040001,0x04000100,0x00040101,0x04040000,0x00040100,0x00000000,0x04000000,0x00040101,
                0x04040100,0x00000100,0x00000001,0x00040000,0x00000101,0x00040001,0x04040000,0x04000101,
                0x00000000,0x04040100,0x00040100,0x04040001,0x00040001,0x04000000,0x04040101,0x00000001,
                0x00040101,0x04000001,0x04000000,0x04040101,0x00040000,0x04000100,0x04000101,0x00040100,
                0x04000100,0x00000000,0x04040001,0x00000101,0x04000001,0x00040101,0x00000100,0x04040000,
            },
            new uint[64] { // nibble 3
                0x00401008,0x10001000,0x00000008,0x10401008,0x00000000,0x10400000,0x10001008,0x00400008,
                0x10000008,0x00401008,0x00400000,0x10000000,0x10400008,0x00401000,0x00001000,0x00000008,
                0x00401000,0x10001008,0x10400000,0x00001000,0x00001008,0x00000000,0x00400008,0x10401000,
                0x10001000,0x10400008,0x10401008,0x00400000,0x10400008,0x00001008,0x00400000,0x10000008,
                0x00000020,0x08000420,0x08010420,0x00010020,0x00401000,0x10001000,0x00000008,0x10400000,
                0x10001008,0x00000000,0x00001000,0x00400008,0x00000000,0x10400008,0x10401000,0x00001000,
                0x10000000,0x10401008,0x00401008,0x00400000,0x10401008,0x00000008,0x10001000,0x00401008,
                0x00400008,0x00401000,0x10400000,0x10001008,0x00001008,0x10000000,0x10000008,0x10401000,
            },
            new uint[64] { // nibble 4
                0x08000000,0x00010000,0x00000400,0x08010420,0x10401000,0x10000008,0x10000000,0x00001008,
                0x08010020,0x08000400,0x00010420,0x08010000,0x00010000,0x00000020,0x08000020,0x00010400,
                0x08000420,0x08010020,0x08010400,0x00000000,0x00010400,0x08000000,0x00010020,0x00000420,
                0x08000400,0x00010420,0x00000000,0x08000020,0x08010000,0x00000400,0x00000420,0x08010400,
                0x08010400,0x08000420,0x00010020,0x08010000,0x00010000,0x00000020,0x08000020,0x08000400,
                0x08000000,0x00010400,0x08010420,0x00000000,0x00010420,0x08000000,0x00000400,0x00010020,
                0x08000420,0x00000400,0x00000000,0x08010420,0x08010020,0x08010400,0x00000420,0x00010000,
                0x00010400,0x08010020,0x08000400,0x00000420,0x00000020,0x00010420,0x08010000,0x08000020,
            },
            new uint[64] { // nibble 5
                0x80000040,0x00200040,0x00000000,0x80202000,0x00200040,0x00002000,0x80002040,0x00200000,
                0x00002040,0x80202040,0x00202000,0x80000000,0x80002000,0x80000040,0x80200000,0x00202040,
                0x00200000,0x80002040,0x80200040,0x00000000,0x00002000,0x00000040,0x80202000,0x80200040,
                0x80202040,0x80200000,0x80000000,0x00002040,0x00000040,0x00202000,0x00202040,0x80002000,
                0x00002040,0x80000000,0x80002000,0x00202040,0x80202000,0x00200040,0x00000000,0x80002000,
                0x80000000,0x00002000,0x80200040,0x00200000,0x00200040,0x80202040,0x00202000,0x00000040,
                0x80202040,0x00202000,0x00200000,0x80002040,0x80000040,0x80200000,0x00202040,0x00000000,
                0x00002000,0x80000040,0x80002040,0x80202000,0x80200000,0x00002040,0x00000040,0x80200040,
            },
            new uint[64] { // nibble 6
                0x00004000,0x00000200,0x01000200,0x01000004,0x01004204,0x00004004,0x00004200,0x00000000,
                0x01000000,0x01000204,0x00000204,0x01004000,0x00000004,0x01004200,0x01004000,0x00000204,
                0x01000204,0x00004000,0x00004004,0x01004204,0x00000000,0x01000200,0x01000004,0x00004200,
                0x01004004,0x00004204,0x01004200,0x00000004,0x00004204,0x01004004,0x00000200,0x01000000,
                0x00004204,0x01004000,0x01004004,0x00000204,0x00004000,0x00000200,0x01000000,0x01004004,
                0x01000204,0x00004204,0x00004200,0x00000000,0x00000200,0x01000004,0x00000004,0x01000200,
                0x00000000,0x01000204,0x01000200,0x00004200,0x00000204,0x00004000,0x01004204,0x01000000,
                0x01004200,0x00000004,0x00004004,0x01004204,0x01000004,0x01004200,0x01004000,0x00004004,
            },
            new uint[64] { // nibble 7
                0x20800080,0x20820000,0x00020080,0x00000000,0x20020000,0x00800080,0x20800000,0x20820080,
                0x00000080,0x20000000,0x00820000,0x00020080,0x00820080,0x20020080,0x20000080,0x20800000,
                0x00020000,0x00820080,0x00800080,0x20020000,0x20820080,0x20000080,0x00000000,0x00820000,
                0x20000000,0x00800000,0x20020080,0x20800080,0x00800000,0x00020000,0x20820000,0x00000080,
                0x00800000,0x00020000,0x20000080,0x20820080,0x00020080,0x20000000,0x00000000,0x00820000,
                0x20800080,0x20020080,0x20020000,0x00800080,0x20820000,0x00000080,0x00800080,0x20020000,
                0x20820080,0x00800000,0x20800000,0x20000080,0x00820000,0x00020080,0x20020080,0x20800000,
                0x00000080,0x20820000,0x00820080,0x00000000,0x20000000,0x20800080,0x00020000,0x00820080,
            },
        };

        // --- S-P table cho HEADER (HeaderData_DES_SPtrans trong PackAggregate.cpp) ---
        // QUAN TRONG: thu tu trong file C++ la nibble 0,1,2,3,5,6,4,7 (nibble 4 va 5 bi hoan vi)
        // Array index:                                                  0,1,2,3,4,5,6,7
        static readonly uint[][] HeaderSP = new uint[8][]
        {
            new uint[64] { // array[0] = nibble 0
                0x02080800,0x00080000,0x02000002,0x02080802,0x02000000,0x00080802,0x00080002,0x02000002,
                0x00080802,0x02080800,0x02080000,0x00000802,0x02080802,0x00080800,0x02080000,0x02000802,
                0x02000802,0x02000000,0x00000000,0x00080002,0x00080000,0x00000002,0x02000800,0x00080800,
                0x02080802,0x02080000,0x00000802,0x02000800,0x00000002,0x00000800,0x00080800,0x02080002,
                0x00000800,0x02000802,0x02080002,0x00000000,0x00000000,0x02080802,0x02000800,0x00080002,
                0x02080800,0x00080000,0x00000802,0x02000800,0x02080002,0x00000800,0x00080800,0x02000002,
                0x00080802,0x00000002,0x02000002,0x02080000,0x02000000,0x00000802,0x00080002,0x00000000,
                0x00080000,0x02000000,0x02000802,0x02080800,0x00000002,0x02080002,0x00000800,0x00080802,
            },
            new uint[64] { // array[1] = nibble 1
                0x40108010,0x00000000,0x00108000,0x40100000,0x40000010,0x00008010,0x40008000,0x00108000,
                0x00008000,0x40100010,0x00000010,0x40008000,0x00100010,0x40108000,0x40100000,0x00000010,
                0x00100000,0x40008010,0x40100010,0x00008000,0x00108010,0x40000000,0x00000000,0x00100010,
                0x40008010,0x00108010,0x40108000,0x40000010,0x40000000,0x00100000,0x00008010,0x40108010,
                0x00100010,0x40108000,0x40008000,0x00108010,0x40108010,0x00100010,0x40000010,0x00000000,
                0x40000000,0x00008010,0x00100000,0x40100010,0x00008000,0x40000000,0x00108010,0x40008010,
                0x40108000,0x00008000,0x00000000,0x40000010,0x00000010,0x40108010,0x00108000,0x40100000,
                0x40100010,0x00100000,0x00008010,0x40008000,0x40008010,0x00000010,0x40100000,0x00108000,
            },
            new uint[64] { // array[2] = nibble 2
                0x04000001,0x04040100,0x00000100,0x04000101,0x00040001,0x04000000,0x04000101,0x00040100,
                0x04000100,0x00040000,0x04040000,0x00000001,0x04040101,0x00000101,0x00000001,0x04040001,
                0x00000000,0x00040001,0x04040100,0x00000100,0x00000101,0x04040101,0x00040000,0x04000001,
                0x00040101,0x04000001,0x04000000,0x04040101,0x04040001,0x04000100,0x00040101,0x04040000,
                0x00040100,0x00000000,0x04000000,0x00040101,0x04040100,0x00000100,0x00000001,0x00040000,
                0x00000101,0x00040001,0x04040000,0x04000101,0x00000000,0x04040100,0x00040100,0x04040001,
                0x00040001,0x04000000,0x04040101,0x00000001,0x00040000,0x04000100,0x04000101,0x00040100,
                0x04000100,0x00000000,0x04040001,0x00000101,0x04000001,0x00040101,0x00000100,0x04040000,
            },
            new uint[64] { // array[3] = nibble 3
                0x00401008,0x10001000,0x00000008,0x10401008,0x00000000,0x10400000,0x10001008,0x00400008,
                0x10000008,0x00401008,0x00400000,0x10000000,0x10400008,0x00401000,0x00001000,0x00000008,
                0x00401000,0x10001008,0x10400000,0x00001000,0x00001008,0x00000000,0x00400008,0x10401000,
                0x10001000,0x10400008,0x10401008,0x00400000,0x10400008,0x00001008,0x00400000,0x10000008,
                0x00000020,0x08000420,0x08010420,0x00010020,0x00401000,0x10001000,0x00000008,0x10400000,
                0x10001008,0x00000000,0x00001000,0x00400008,0x00000000,0x10400008,0x10401000,0x00001000,
                0x10000000,0x10401008,0x00401008,0x00400000,0x10401008,0x00000008,0x10001000,0x00401008,
                0x00400008,0x00401000,0x10400000,0x10001008,0x00001008,0x10000000,0x10000008,0x10401000,
            },
            new uint[64] { // array[4] = nibble 5 (trong C++ array nibble 5 dung o vi tri thu 4)
                0x80000040,0x00200040,0x00000000,0x80202000,0x00200040,0x00002000,0x80002040,0x00200000,
                0x00002040,0x80202040,0x00202000,0x80000000,0x00000040,0x00202000,0x00202040,0x80002000,
                0x00002040,0x80000000,0x80002000,0x00202040,0x80002000,0x80000040,0x80200000,0x00202040,
                0x00200000,0x80002040,0x80200040,0x00000000,0x00002000,0x00000040,0x80202000,0x80200040,
                0x80202040,0x80200000,0x80000000,0x00002040,0x80202000,0x00200040,0x00000000,0x80002000,
                0x80000000,0x00002000,0x80200040,0x00200000,0x00200040,0x80202040,0x00202000,0x00000040,
                0x80202040,0x00202000,0x00200000,0x80002040,0x80000040,0x80200000,0x00202040,0x00000000,
                0x00002000,0x80000040,0x80002040,0x80202000,0x80200000,0x00002040,0x00000040,0x80200040,
            },
            new uint[64] { // array[5] = nibble 6 (trong C++ array nibble 6 dung o vi tri thu 5)
                0x00004000,0x00000200,0x01000200,0x01000004,0x01004204,0x00004004,0x00004200,0x00000000,
                0x01000000,0x01000204,0x00000204,0x01004000,0x00000004,0x01004200,0x01004000,0x00000204,
                0x01000204,0x00004000,0x00004004,0x01004204,0x00000000,0x01000200,0x01000004,0x00004200,
                0x01004004,0x00004204,0x01004200,0x00000004,0x00004204,0x01004004,0x00000200,0x01000000,
                0x00004204,0x01004000,0x01004004,0x00000204,0x00004000,0x00000200,0x01000000,0x01004004,
                0x01000204,0x00004204,0x00004200,0x00000000,0x00000200,0x01000004,0x00000004,0x01000200,
                0x00000000,0x01000204,0x01000200,0x00004200,0x00000204,0x00004000,0x01004204,0x01000000,
                0x01004200,0x00000004,0x00004004,0x01004204,0x01000004,0x01004200,0x01004000,0x00004004,
            },
            new uint[64] { // array[6] = nibble 4 (trong C++ array nibble 4 dung o vi tri thu 6)
                0x08000000,0x00010000,0x00000400,0x08010420,0x10401000,0x10000008,0x10000000,0x00001008,
                0x08010020,0x08000400,0x00010420,0x08010000,0x00010000,0x00000020,0x08000020,0x00010400,
                0x08000420,0x08010020,0x08010400,0x00000000,0x00010400,0x08000000,0x00010020,0x00000420,
                0x08000400,0x00010420,0x00000000,0x08000020,0x08010000,0x00000400,0x00000420,0x08010400,
                0x08010400,0x08000420,0x00010020,0x08010000,0x00010000,0x00000020,0x08000020,0x08000400,
                0x08000000,0x00010400,0x08010420,0x00000000,0x00010420,0x08000000,0x00000400,0x00010020,
                0x08000420,0x00000400,0x00000000,0x08010420,0x08010020,0x08010400,0x00000420,0x00010000,
                0x00010400,0x08010020,0x08000400,0x00000420,0x00000020,0x00010420,0x08010000,0x08000020,
            },
            new uint[64] { // array[7] = nibble 7
                0x20800080,0x20820000,0x00020080,0x00000000,0x20020000,0x00800080,0x20800000,0x20820080,
                0x00000080,0x20000000,0x00820000,0x00020080,0x00820080,0x20020080,0x20000080,0x20800000,
                0x00020000,0x00820080,0x00800080,0x20020000,0x20820080,0x20000080,0x00000000,0x00820000,
                0x20000000,0x00800000,0x20020080,0x20800080,0x00800000,0x00020000,0x20820000,0x00000080,
                0x00800000,0x00020000,0x20000080,0x20820080,0x00020080,0x20000000,0x00000000,0x00820000,
                0x20800080,0x20020080,0x20020000,0x00800080,0x20820000,0x00000080,0x00800080,0x20020000,
                0x20820080,0x00800000,0x20800000,0x20000080,0x00820000,0x00020080,0x20020080,0x20800000,
                0x00000080,0x20820000,0x00820080,0x00000000,0x20000000,0x20800080,0x00020000,0x00820080,
            },
        };

        // des_skb - dung cho key schedule (giong OpenSSL chuan)
        static readonly uint[][] des_skb = new uint[8][]
        {
            new uint[64]{
                0x00000000,0x00000010,0x20000000,0x20000010,0x00010000,0x00010010,0x20010000,0x20010010,
                0x00000800,0x00000810,0x20000800,0x20000810,0x00010800,0x00010810,0x20010800,0x20010810,
                0x00000020,0x00000030,0x20000020,0x20000030,0x00010020,0x00010030,0x20010020,0x20010030,
                0x00000820,0x00000830,0x20000820,0x20000830,0x00010820,0x00010830,0x20010820,0x20010830,
                0x00080000,0x00080010,0x20080000,0x20080010,0x00090000,0x00090010,0x20090000,0x20090010,
                0x00080800,0x00080810,0x20080800,0x20080810,0x00090800,0x00090810,0x20090800,0x20090810,
                0x00080020,0x00080030,0x20080020,0x20080030,0x00090020,0x00090030,0x20090020,0x20090030,
                0x00080820,0x00080830,0x20080820,0x20080830,0x00090820,0x00090830,0x20090820,0x20090830,
            },
            new uint[64]{
                0x00000000,0x02000000,0x00002000,0x02002000,0x00200000,0x02200000,0x00202000,0x02202000,
                0x00000004,0x02000004,0x00002004,0x02002004,0x00200004,0x02200004,0x00202004,0x02202004,
                0x00000400,0x02000400,0x00002400,0x02002400,0x00200400,0x02200400,0x00202400,0x02202400,
                0x00000404,0x02000404,0x00002404,0x02002404,0x00200404,0x02200404,0x00202404,0x02202404,
                0x10000000,0x12000000,0x10002000,0x12002000,0x10200000,0x12200000,0x10202000,0x12202000,
                0x10000004,0x12000004,0x10002004,0x12002004,0x10200004,0x12200004,0x10202004,0x12202004,
                0x10000400,0x12000400,0x10002400,0x12002400,0x10200400,0x12200400,0x10202400,0x12202400,
                0x10000404,0x12000404,0x10002404,0x12002404,0x10200404,0x12200404,0x10202404,0x12202404,
            },
            new uint[64]{
                0x00000000,0x00000001,0x00040000,0x00040001,0x01000000,0x01000001,0x01040000,0x01040001,
                0x00000002,0x00000003,0x00040002,0x00040003,0x01000002,0x01000003,0x01040002,0x01040003,
                0x00000200,0x00000201,0x00040200,0x00040201,0x01000200,0x01000201,0x01040200,0x01040201,
                0x00000202,0x00000203,0x00040202,0x00040203,0x01000202,0x01000203,0x01040202,0x01040203,
                0x08000000,0x08000001,0x08040000,0x08040001,0x09000000,0x09000001,0x09040000,0x09040001,
                0x08000002,0x08000003,0x08040002,0x08040003,0x09000002,0x09000003,0x09040002,0x09040003,
                0x08000200,0x08000201,0x08040200,0x08040201,0x09000200,0x09000201,0x09040200,0x09040201,
                0x08000202,0x08000203,0x08040202,0x08040203,0x09000202,0x09000203,0x09040202,0x09040203,
            },
            new uint[64]{
                0x00000000,0x00100000,0x00000100,0x00100100,0x00000008,0x00100008,0x00000108,0x00100108,
                0x00001000,0x00101000,0x00001100,0x00101100,0x00001008,0x00101008,0x00001108,0x00101108,
                0x04000000,0x04100000,0x04000100,0x04100100,0x04000008,0x04100008,0x04000108,0x04100108,
                0x04001000,0x04101000,0x04001100,0x04101100,0x04001008,0x04101008,0x04001108,0x04101108,
                0x00020000,0x00120000,0x00020100,0x00120100,0x00020008,0x00120008,0x00020108,0x00120108,
                0x00021000,0x00121000,0x00021100,0x00121100,0x00021008,0x00121008,0x00021108,0x00121108,
                0x04020000,0x04120000,0x04020100,0x04120100,0x04020008,0x04120008,0x04020108,0x04120108,
                0x04021000,0x04121000,0x04021100,0x04121100,0x04021008,0x04121008,0x04021108,0x04121108,
            },
            new uint[64]{
                0x00000000,0x10000000,0x00010000,0x10010000,0x00000004,0x10000004,0x00010004,0x10010004,
                0x20000000,0x30000000,0x20010000,0x30010000,0x20000004,0x30000004,0x20010004,0x30010004,
                0x00100000,0x10100000,0x00110000,0x10110000,0x00100004,0x10100004,0x00110004,0x10110004,
                0x20100000,0x30100000,0x20110000,0x30110000,0x20100004,0x30100004,0x20110004,0x30110004,
                0x00001000,0x10001000,0x00011000,0x10011000,0x00001004,0x10001004,0x00011004,0x10011004,
                0x20001000,0x30001000,0x20011000,0x30011000,0x20001004,0x30001004,0x20011004,0x30011004,
                0x00101000,0x10101000,0x00111000,0x10111000,0x00101004,0x10101004,0x00111004,0x10111004,
                0x20101000,0x30101000,0x20111000,0x30111000,0x20101004,0x30101004,0x20111004,0x30111004,
            },
            new uint[64]{
                0x00000000,0x08000000,0x00000008,0x08000008,0x00000400,0x08000400,0x00000408,0x08000408,
                0x00020000,0x08020000,0x00020008,0x08020008,0x00020400,0x08020400,0x00020408,0x08020408,
                0x00000001,0x08000001,0x00000009,0x08000009,0x00000401,0x08000401,0x00000409,0x08000409,
                0x00020001,0x08020001,0x00020009,0x08020009,0x00020401,0x08020401,0x00020409,0x08020409,
                0x02000000,0x0A000000,0x02000008,0x0A000008,0x02000400,0x0A000400,0x02000408,0x0A000408,
                0x02020000,0x0A020000,0x02020008,0x0A020008,0x02020400,0x0A020400,0x02020408,0x0A020408,
                0x02000001,0x0A000001,0x02000009,0x0A000009,0x02000401,0x0A000401,0x02000409,0x0A000409,
                0x02020001,0x0A020001,0x02020009,0x0A020009,0x02020401,0x0A020401,0x02020409,0x0A020409,
            },
            new uint[64]{
                0x00000000,0x00000100,0x00080000,0x00080100,0x01000000,0x01000100,0x01080000,0x01080100,
                0x00000010,0x00000110,0x00080010,0x00080110,0x01000010,0x01000110,0x01080010,0x01080110,
                0x00200000,0x00200100,0x00280000,0x00280100,0x01200000,0x01200100,0x01280000,0x01280100,
                0x00200010,0x00200110,0x00280010,0x00280110,0x01200010,0x01200110,0x01280010,0x01280110,
                0x00000200,0x00000300,0x00080200,0x00080300,0x01000200,0x01000300,0x01080200,0x01080300,
                0x00000210,0x00000310,0x00080210,0x00080310,0x01000210,0x01000310,0x01080210,0x01080310,
                0x00200200,0x00200300,0x00280200,0x00280300,0x01200200,0x01200300,0x01280200,0x01280300,
                0x00200210,0x00200310,0x00280210,0x00280310,0x01200210,0x01200310,0x01280210,0x01280310,
            },
            new uint[64]{
                0x00000000,0x04000000,0x00040000,0x04040000,0x00000002,0x04000002,0x00040002,0x04040002,
                0x00002000,0x04002000,0x00042000,0x04042000,0x00002002,0x04002002,0x00042002,0x04042002,
                0x00000020,0x04000020,0x00040020,0x04040020,0x00000022,0x04000022,0x00040022,0x04040022,
                0x00002020,0x04002020,0x00042020,0x04042020,0x00002022,0x04002022,0x00042022,0x04042022,
                0x00000800,0x04000800,0x00040800,0x04040800,0x00000802,0x04000802,0x00040802,0x04040802,
                0x00002800,0x04002800,0x00042800,0x04042800,0x00002802,0x04002802,0x00042802,0x04042802,
                0x00000820,0x04000820,0x00040820,0x04040820,0x00000822,0x04000822,0x00040822,0x04040822,
                0x00002820,0x04002820,0x00042820,0x04042820,0x00002822,0x04002822,0x00042822,0x04042822,
            },
        };

        // Tao key schedule tu 8-byte key (giong DES_set_key trong mydes.cpp)
        static uint[] SetKey(byte[] key8)
        {
            uint[] ks = new uint[32]; // 16 rounds x 2 uint
            // c2l: little-endian
            uint c = (uint)(key8[0] | (key8[1]<<8) | (key8[2]<<16) | (key8[3]<<24));
            uint d = (uint)(key8[4] | (key8[5]<<8) | (key8[6]<<16) | (key8[7]<<24));

            // PC1
            uint t;
            PERM_OP(ref d, ref c, out t, 4,  0x0f0f0f0f);
            HPERM_OP(ref c, out t, -2, 0xcccc0000);
            HPERM_OP(ref d, out t, -2, 0xcccc0000);
            PERM_OP(ref d, ref c, out t, 1,  0x55555555);
            PERM_OP(ref c, ref d, out t, 8,  0x00ff00ff);
            PERM_OP(ref d, ref c, out t, 1,  0x55555555);
            d = (((d & 0x000000ff) << 16) | (d & 0x0000ff00) |
                 ((d & 0x00ff0000) >> 16) | ((c & 0xf0000000) >> 4));
            c &= 0x0fffffff;

            int[] shifts2 = {0,0,1,1,1,1,1,1,0,1,1,1,1,1,1,0};
            for (int i = 0; i < 16; i++)
            {
                if (shifts2[i] != 0) { c = ((c >> 2) | (c << 26)); d = ((d >> 2) | (d << 26)); }
                else                 { c = ((c >> 1) | (c << 27)); d = ((d >> 1) | (d << 27)); }
                c &= 0x0fffffff; d &= 0x0fffffff;

                uint s = des_skb[0][(c    ) & 0x3f] |
                         des_skb[1][((c>> 6)&0x03)|((c>> 7)&0x3c)] |
                         des_skb[2][((c>>13)&0x0f)|((c>>14)&0x30)] |
                         des_skb[3][((c>>20)&0x01)|((c>>21)&0x06)|((c>>22)&0x38)];
                uint tt = des_skb[4][(d    ) & 0x3f] |
                          des_skb[5][((d>> 7)&0x03)|((d>> 8)&0x3c)] |
                          des_skb[6][ (d>>15)&0x3f] |
                          des_skb[7][((d>>21)&0x0f)|((d>>22)&0x30)];

                uint t2 = ((tt << 16) | (s & 0x0000ffff));
                ks[i*2    ] = RotR(t2, 30);
                t2 = ((s >> 16) | (tt & 0xffff0000));
                ks[i*2 + 1] = RotR(t2, 26);
            }
            return ks;
        }

        static uint RotR(uint v, int n) { return (v >> n) | (v << (32 - n)); }

        static void PERM_OP(ref uint a, ref uint b, out uint t, int n, uint m)
        {
            t = (((a >> n) ^ b) & m);
            b ^= t;
            a ^= (t << n);
        }
        static void HPERM_OP(ref uint a, out uint t, int n, uint m)
        {
            t = ((((a << (16-n)) ^ a) & m));
            a = a ^ t ^ (t >> (16-n));
        }

        // DES_encrypt2 (khong co IP/FP, dung cho Triple-DES inner rounds)
        static void DES_encrypt2(uint[] data, uint[] ks, uint[][] sp, bool enc)
        {
            uint l = RotR(data[1], 29); // Fix: l <- data[1], rotl(3) = rotr(29)
            uint r = RotR(data[0], 29); // Fix: r <- data[0], rotl(3) = rotr(29)
            uint[] s = ks;

            if (enc)
            {
                for (int i = 0; i < 32; i += 8)
                {
                    D_ENCRYPT(ref l, ref r, i+0, s, sp);
                    D_ENCRYPT(ref r, ref l, i+2, s, sp);
                    D_ENCRYPT(ref l, ref r, i+4, s, sp);
                    D_ENCRYPT(ref r, ref l, i+6, s, sp);
                }
            }
            else
            {
                for (int i = 30; i >= 0; i -= 8) // Fix: >= 0 de xu ly subkey [0..1]
                {
                    D_ENCRYPT(ref l, ref r, i-0, s, sp);
                    D_ENCRYPT(ref r, ref l, i-2, s, sp);
                    D_ENCRYPT(ref l, ref r, i-4, s, sp);
                    D_ENCRYPT(ref r, ref l, i-6, s, sp);
                }
            }

            data[0] = RotR(l, 3); // Fix: rotr(3), data[0] <- l
            data[1] = RotR(r, 3); // Fix: rotr(3), data[1] <- r
        }

        static void D_ENCRYPT(ref uint LL, ref uint R, int S, uint[] s, uint[][] sp)
        {
            uint u = R ^ s[S];
            uint t = R ^ s[S+1];
            t = RotR(t, 4); // ROTATE(t,4) = _lrotr(t,4) = rotate RIGHT 4
            LL ^= sp[0][(u >>  2) & 0x3f] ^ sp[2][(u >> 10) & 0x3f] ^
                  sp[4][(u >> 18) & 0x3f] ^ sp[6][(u >> 26) & 0x3f] ^
                  sp[1][(t >>  2) & 0x3f] ^ sp[3][(t >> 10) & 0x3f] ^
                  sp[5][(t >> 18) & 0x3f] ^ sp[7][(t >> 26) & 0x3f];
        }

        // IP permutation
        static void IP(ref uint l, ref uint r)
        {
            uint tt;
            PERM_OP(ref r, ref l, out tt, 4,  0x0f0f0f0f);
            PERM_OP(ref l, ref r, out tt, 16, 0x0000ffff);
            PERM_OP(ref r, ref l, out tt, 2,  0x33333333);
            PERM_OP(ref l, ref r, out tt, 8,  0x00ff00ff);
            PERM_OP(ref r, ref l, out tt, 1,  0x55555555);
        }

        // FP permutation
        // Python: r,l=PO(r,l,1); l,r=PO(l,r,8); r,l=PO(r,l,2); l,r=PO(l,r,16); r,l=PO(r,l,4)
        static void FP(ref uint l, ref uint r)
        {
            uint tt;
            PERM_OP(ref r, ref l, out tt, 1,  0x55555555);
            PERM_OP(ref l, ref r, out tt, 8,  0x00ff00ff);
            PERM_OP(ref r, ref l, out tt, 2,  0x33333333);
            PERM_OP(ref l, ref r, out tt, 16, 0x0000ffff);
            PERM_OP(ref r, ref l, out tt, 4,  0x0f0f0f0f);
        }

        // Encrypt/decrypt 1 block 8 bytes voi Triple-DES EDE
        static void TripleDESBlock(byte[] buf, int off, uint[] ks1, uint[] ks2, uint[] ks3, uint[][] sp, bool encrypt)
        {
            uint[] data = new uint[2];
            // c2l: little-endian
            data[0] = (uint)(buf[off] | (buf[off+1]<<8) | (buf[off+2]<<16) | (buf[off+3]<<24));
            data[1] = (uint)(buf[off+4] | (buf[off+5]<<8) | (buf[off+6]<<16) | (buf[off+7]<<24));

            uint l = data[0], r = data[1];
            IP(ref l, ref r);
            data[0] = l; data[1] = r;

            if (encrypt)
            {
                DES_encrypt2(data, ks1, sp, true);
                DES_encrypt2(data, ks2, sp, false);
                DES_encrypt2(data, ks3, sp, true);
            }
            else
            {
                DES_encrypt2(data, ks3, sp, false);
                DES_encrypt2(data, ks2, sp, true);
                DES_encrypt2(data, ks1, sp, false);
            }

            l = data[0]; r = data[1];
            FP(ref l, ref r); // Fix: l truoc r, khop voi C++
            // l2c: little-endian
            buf[off]   = (byte)(l);       buf[off+1] = (byte)(l>>8);
            buf[off+2] = (byte)(l>>16);   buf[off+3] = (byte)(l>>24);
            buf[off+4] = (byte)(r);       buf[off+5] = (byte)(r>>8);
            buf[off+6] = (byte)(r>>16);   buf[off+7] = (byte)(r>>24);
        }

        // --- Public API giong cu ---

        // key24 = [k1(8) | k2(8) | k3(8)] tu DeriveKey
        static void ProcessBlocks(byte[] data, byte[] key24, uint[][] sp, bool encrypt)
        {
            byte[] k1 = new byte[8]; Array.Copy(key24,  0, k1, 0, 8);
            byte[] k2 = new byte[8]; Array.Copy(key24,  8, k2, 0, 8);
            byte[] k3 = new byte[8]; Array.Copy(key24, 16, k3, 0, 8);
            uint[] ks1 = SetKey(k1);
            uint[] ks2 = SetKey(k2);
            uint[] ks3 = SetKey(k3);
            for (int i = 0; i < data.Length; i += 8)
                TripleDESBlock(data, i, ks1, ks2, ks3, sp, encrypt);
        }

        public static byte[] EncryptData(byte[] data, byte[] key24)
        {
            int padded = (data.Length + 7) & ~7;
            byte[] buf = new byte[padded];
            Array.Copy(data, buf, data.Length);
            ProcessBlocks(buf, key24, DataSP, true);
            return buf;
        }
        public static byte[] DecryptData(byte[] data, byte[] key24)
        {
            byte[] buf = (byte[])data.Clone();
            ProcessBlocks(buf, key24, DataSP, false);
            return buf;
        }
        public static byte[] EncryptHeader(byte[] data, byte[] key24)
        {
            int padded = (data.Length + 7) & ~7;
            byte[] buf = new byte[padded];
            Array.Copy(data, buf, data.Length);
            ProcessBlocks(buf, key24, HeaderSP, true);
            return buf;
        }
        public static byte[] DecryptHeader(byte[] data, byte[] key24)
        {
            byte[] buf = (byte[])data.Clone();
            ProcessBlocks(buf, key24, HeaderSP, false);
            return buf;
        }
    }

    static class PakCrypto
    {
        public static byte[] DeriveKey(string password)
        {
            byte[] md5 = MD5.Create().ComputeHash(Encoding.ASCII.GetBytes(password));
            var key = new byte[24];
            Array.Copy(md5, 0,  key, 0,  8);
            Array.Copy(md5, 8,  key, 8,  8);
            Array.Copy(md5, 4,  key, 16, 8);
            return key;
        }

        public static byte[] PadTo8(byte[] data)
        {
            int padded = (data.Length + 7) & ~7;
            if (padded == data.Length) return data;
            var buf = new byte[padded];
            Array.Copy(data, buf, data.Length);
            return buf;
        }

        // Encrypt/Decrypt file DATA (dung DataSP)
        public static byte[] Encrypt(byte[] data, byte[] key24)
        { return CustomDES.EncryptData(data, key24); }
        public static byte[] Decrypt(byte[] data, byte[] key24)
        { return CustomDES.DecryptData(data, key24); }

        // Encrypt/Decrypt HEADER (dung HeaderSP)
        public static byte[] EncryptHdr(byte[] data, byte[] key24)
        { return CustomDES.EncryptHeader(data, key24); }
        public static byte[] DecryptHdr(byte[] data, byte[] key24)
        { return CustomDES.DecryptHeader(data, key24); }
    }

    // =========================================================
    //  zlib raw-deflate
    // =========================================================
    static class ZlibHelper
    {
        public static byte[] Compress(byte[] data)
        {
            using (var ms = new MemoryStream())
            {
                using (var ds = new DeflateStream(ms, CompressionMode.Compress, true))
                    ds.Write(data, 0, data.Length);
                return ms.ToArray();
            }
        }

        public static byte[] Decompress(byte[] data, int uncompressedSize)
        {
            using (var ms = new MemoryStream(data))
            using (var ds = new DeflateStream(ms, CompressionMode.Decompress))
            {
                var result = new byte[uncompressedSize];
                int total  = 0;
                while (total < uncompressedSize)
                {
                    int n = ds.Read(result, total, uncompressedSize - total);
                    if (n == 0) break;
                    total += n;
                }
                return result;
            }
        }
    }

    // =========================================================
    //  Struct <-> byte[]
    // =========================================================
    static class StructHelper
    {
        // Doc struct tu mang byte tai vi tri offset cho truoc
        public static T FromBytes<T>(byte[] buf, int offset) where T : struct
        {
            int size = Marshal.SizeOf(typeof(T));
            if (offset + size > buf.Length)
                throw new ArgumentException(
                    "FromBytes: offset " + offset + " + size " + size +
                    " vuot qua buf.Length " + buf.Length);
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(buf, offset, ptr, size);
                return (T)Marshal.PtrToStructure(ptr, typeof(T));
            }
            finally { Marshal.FreeHGlobal(ptr); }
        }

        // Doc struct truc tiep tu stream (khong buffering)
        public static T ReadStream<T>(Stream s) where T : struct
        {
            int    size = Marshal.SizeOf(typeof(T));
            byte[] buf  = new byte[size];
            int    read = 0;
            while (read < size)
            {
                int n = s.Read(buf, read, size - read);
                if (n == 0) throw new EndOfStreamException("Het du lieu khi doc struct.");
                read += n;
            }
            return FromBytes<T>(buf, 0);
        }

        // Chuyen struct thanh byte[]
        public static byte[] ToBytes<T>(T value) where T : struct
        {
            int  size = Marshal.SizeOf(typeof(T));
            var  buf  = new byte[size];
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(value, ptr, false);
                Marshal.Copy(ptr, buf, 0, size);
            }
            finally { Marshal.FreeHGlobal(ptr); }
            return buf;
        }
    }

    // =========================================================
    //  Entry record
    // =========================================================
    class PakEntry
    {
        public string Name;
        public uint   FileOffset;
        public uint   Size;
        public uint   CRC;
    }

    // =========================================================
    //  PAK reader / writer
    // =========================================================
    static class PakArchive
    {
        const uint MAGIC   = 0x4B415058u; // "XPAK"
        const uint VERSION = 9;

        const uint FLAG_COMPRESS         = 0x1u;
        const uint FLAG_ENCRYPT          = 0x2u;
        const uint FLAG_ENCRYPT_HDR_ONLY = 0x4u;

        static readonly int SzPackHeader   = Marshal.SizeOf(typeof(PackHeader));
        static readonly int SzFileInfo1    = Marshal.SizeOf(typeof(FileInfo1));
        static readonly int SzFileSizeInfo = Marshal.SizeOf(typeof(FileSizeInfo));

        // ----------------------------------------------------------
        //  LIST
        // ----------------------------------------------------------
        static readonly string DEFAULT_PASSWORD = "20210112taozhi"; // = PackAggregate::GetDefaultPassword()

        public static void List(string pakPath, string password)
        {
            using (var fs = new FileStream(pakPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                PackHeader hdr = StructHelper.ReadStream<PackHeader>(fs);
                ValidateHeader(hdr);

                // Neu file co ma hoa ma khong truyen password -> tu dung default password cua C++
                bool needKey0 = (hdr.Flags & (FLAG_ENCRYPT | FLAG_ENCRYPT_HDR_ONLY)) != 0;
                if (needKey0 && string.IsNullOrEmpty(password))
                    password = DEFAULT_PASSWORD;
                byte[] key24 = !string.IsNullOrEmpty(password) ? PakCrypto.DeriveKey(password) : null;

                Console.WriteLine("File    : " + pakPath);
                Console.WriteLine("Version : " + hdr.Version);
                Console.WriteLine("Files   : " + hdr.FileNum);
                Console.WriteLine("Flags   : 0x" + hdr.Flags.ToString("X"));
                Console.WriteLine(new string('-', 80));
                Console.WriteLine(PadRight("#", 5) + PadRight("Ten file", 52) +
                                  PadLeft("Size", 12) + PadLeft("Offset", 12));
                Console.WriteLine(new string('-', 80));

                List<PakEntry> entries = ReadEntries(fs, hdr, key24);
                for (int i = 0; i < entries.Count; i++)
                {
                    PakEntry e = entries[i];
                    Console.WriteLine(
                        PadRight((i + 1).ToString(), 5) +
                        PadRight(e.Name, 52) +
                        PadLeft(e.Size.ToString(), 12) +
                        PadLeft(e.FileOffset.ToString(), 12));
                }
            }
        }

        // ----------------------------------------------------------
        //  UNPACK
        // ----------------------------------------------------------
        public static void Unpack(string pakPath, string outDir, string password)
        {
            Console.WriteLine("Unpack : " + pakPath);
            Console.WriteLine("Output : " + outDir);

            using (var fs = new FileStream(pakPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                PackHeader hdr = StructHelper.ReadStream<PackHeader>(fs);
                ValidateHeader(hdr);

                bool needKey = (hdr.Flags & (FLAG_ENCRYPT | FLAG_ENCRYPT_HDR_ONLY)) != 0;
                // Neu file co ma hoa ma khong truyen password -> tu dung default password cua C++
                if (needKey && string.IsNullOrEmpty(password))
                    password = DEFAULT_PASSWORD;
                byte[] key24 = !string.IsNullOrEmpty(password) ? PakCrypto.DeriveKey(password) : null;
                if (needKey && key24 == null)
                    throw new Exception("File duoc ma hoa, can cung cap password!");

                Console.WriteLine("Version=" + hdr.Version +
                                  " Files="   + hdr.FileNum +
                                  " Flags=0x" + hdr.Flags.ToString("X"));

                List<PakEntry> entries = ReadEntries(fs, hdr, key24);
                Directory.CreateDirectory(outDir);

                int ok = 0, fail = 0;
                for (int i = 0; i < entries.Count; i++)
                {
                    PakEntry e = entries[i];
                    Console.Write("  [" + (i + 1) + "/" + entries.Count + "] " + e.Name + " ... ");
                    try
                    {
                        ExtractEntry(fs, e, hdr.Flags, hdr.Version, key24, outDir);
                        ok++;
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("LOI: " + ex.Message);
                        fail++;
                    }
                }
                Console.WriteLine("");
                Console.WriteLine("Hoan tat: " + ok + " OK, " + fail + " loi.");
            }
        }

        static void ExtractEntry(FileStream fs, PakEntry e, uint globalFlags,
                                 uint version, byte[] key24, string outDir)
        {
            long dataOffset = (long)SzPackHeader + (long)e.FileOffset;
            fs.Seek(dataOffset, SeekOrigin.Begin);

            // Doc FileSizeInfo truc tiep tu stream (khong qua BinaryReader de tranh buffering)
            byte[] fsiRaw = ReadBytes(fs, SzFileSizeInfo);

            // Chi decrypt FileSizeInfo khi FLAG_ENCRYPT (encrypt toan bo data+header)
            // FLAG_ENCRYPT_HDR_ONLY chi ma hoa header table, KHONG ma hoa data block
            bool needKey = (globalFlags & (FLAG_ENCRYPT | FLAG_ENCRYPT_HDR_ONLY)) != 0;
            if (needKey)
                fsiRaw = PakCrypto.Decrypt(fsiRaw, key24);

            FileSizeInfo fsi = StructHelper.FromBytes<FileSizeInfo>(fsiRaw, 0);

            // Payload
            int    payloadSize = (int)(e.Size - (uint)SzFileSizeInfo);
            byte[] payload     = ReadBytes(fs, payloadSize);

            // Per-file flags
            uint fileFlags = version == 9 ? fsi.Flags : globalFlags;

            // Giai ma
            if ((fileFlags & FLAG_ENCRYPT) != 0)
                payload = PakCrypto.Decrypt(payload, key24);

            // Giai nen
            byte[] finalData;
            if ((fileFlags & FLAG_COMPRESS) != 0)
            {
                finalData = ZlibHelper.Decompress(payload, (int)fsi.UncompressedSize);
            }
            else
            {
                int realLen = (int)fsi.UncompressedSize;
                finalData   = new byte[realLen];
                int copyLen = payload.Length < realLen ? payload.Length : realLen;
                Array.Copy(payload, finalData, copyLen);
            }

            string relPath   = e.Name.Replace('/', Path.DirectorySeparatorChar)
                                     .Replace('\\', Path.DirectorySeparatorChar);
            string outPath   = Path.Combine(outDir, relPath);
            string outDirSub = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(outDirSub))
                Directory.CreateDirectory(outDirSub);
            File.WriteAllBytes(outPath, finalData);

            Console.WriteLine("OK (" + finalData.Length.ToString("N0") + " bytes)");
        }

        // ----------------------------------------------------------
        //  PACK
        // ----------------------------------------------------------
        public static void Pack(string inputDir, string pakPath,
                                bool compress, int encrypt, string password)
        {
            Console.WriteLine("Pack : " + inputDir + " -> " + pakPath);

            byte[] key24 = null;
            if (encrypt != 0)
            {
                if (string.IsNullOrEmpty(password))
                    password = "20210112taozhi"; // = PackAggregate::GetDefaultPassword()
                key24 = PakCrypto.DeriveKey(password);
                Console.WriteLine("Ma hoa: encrypt=" + encrypt + " password=" + password);
            }

            string[] files = Directory.GetFiles(inputDir, "*", SearchOption.AllDirectories);
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);

            string baseDir       = inputDir.TrimEnd(Path.DirectorySeparatorChar, '/', '\\');
            int    basePrefixLen = baseDir.Length + 1;

            string tempPath = Path.GetTempFileName();
            try
            {
                var  fi1List    = new List<FileInfo1>();
                var  nameList   = new List<string>();
                uint dataOffset = 0;

                using (var tmp = new FileStream(tempPath, FileMode.Create, FileAccess.Write))
                {
                    for (int i = 0; i < files.Length; i++)
                    {
                        string abs = files[i];
                        string rel = abs.Substring(basePrefixLen)
                                       .Replace(Path.DirectorySeparatorChar, '\\');

                        Console.Write("  [" + (i + 1) + "/" + files.Length + "] " + rel + " ... ");

                        byte[] raw     = File.ReadAllBytes(abs);
                        uint   rawCrc  = Crc32.Compute(raw);
                        uint   rawSize = (uint)raw.Length;

                        var fsi = new FileSizeInfo();
                        fsi.Version          = VERSION;
                        fsi.UncompressedSize = rawSize;
                        fsi.CRC              = rawCrc;
                        fsi.Flags            = 0;

                        byte[] payload;
                        if (compress || encrypt == 1)
                        {
                            if (compress)    fsi.Flags |= FLAG_COMPRESS;
                            if (encrypt == 1) fsi.Flags |= FLAG_ENCRYPT;

                            if (compress)
                            {
                                payload = ZlibHelper.Compress(raw);
                                if (encrypt == 1)
                                {
                                    payload = PakCrypto.PadTo8(payload);
                                    payload = PakCrypto.Encrypt(payload, key24);
                                }
                            }
                            else
                            {
                                payload = PakCrypto.Encrypt(PakCrypto.PadTo8(raw), key24);
                            }
                        }
                        else
                        {
                            payload = raw;
                        }

                        byte[] fsiBytes = StructHelper.ToBytes(fsi);
                        if (encrypt == 1)
                            fsiBytes = PakCrypto.Encrypt(fsiBytes, key24);

                        // CRC = CRC32(fsiBytes || payload)
                        var block = new byte[fsiBytes.Length + payload.Length];
                        Buffer.BlockCopy(fsiBytes, 0, block, 0,              fsiBytes.Length);
                        Buffer.BlockCopy(payload,  0, block, fsiBytes.Length, payload.Length);
                        uint blockCrc  = Crc32.Compute(block);

                        uint totalSize  = (uint)block.Length;
                        uint interspace = (totalSize + 3u) & ~3u;

                        var fi1 = new FileInfo1();
                        fi1.FileID         = Crc32.Compute(Encoding.ASCII.GetBytes(rel.ToLower()));
                        fi1.FileOffset     = dataOffset;
                        fi1.Size           = totalSize;
                        fi1.InterspaceSize = interspace;
                        fi1.CRC            = blockCrc;

                        fi1List.Add(fi1);
                        nameList.Add(rel);

                        tmp.Write(fsiBytes, 0, fsiBytes.Length);
                        tmp.Write(payload,  0, payload.Length);
                        int pad = (int)(interspace - totalSize);
                        if (pad > 0) tmp.Write(new byte[pad], 0, pad);

                        dataOffset += interspace;
                        Console.WriteLine("OK (" + rawSize.ToString("N0") +
                                          " -> " + payload.Length.ToString("N0") + " bytes)");
                    }
                }

                // Xay header table
                byte[] hdrBuf = BuildHeaderTable(fi1List, nameList);
                int    hdrLen = (hdrBuf.Length + 7) & ~7;
                Array.Resize(ref hdrBuf, hdrLen);
                if (encrypt != 0)
                    hdrBuf = PakCrypto.EncryptHdr(hdrBuf, key24);

                uint pakFlags = 0;
                if (compress)     pakFlags |= FLAG_COMPRESS;
                if (encrypt == 1) pakFlags |= FLAG_ENCRYPT;
                if (encrypt == 2) pakFlags |= FLAG_ENCRYPT_HDR_ONLY;

                var hdr = new PackHeader();
                hdr.Magic      = MAGIC;
                hdr.Version    = VERSION;
                hdr.FileNum    = files.Length;
                hdr.Flags      = pakFlags;
                hdr.HeaderSize = hdrLen;

                using (var outFs = new FileStream(pakPath, FileMode.Create, FileAccess.Write))
                {
                    outFs.Write(StructHelper.ToBytes(hdr), 0, SzPackHeader);
                    using (var tmpFs = new FileStream(tempPath, FileMode.Open, FileAccess.Read))
                        tmpFs.CopyTo(outFs);
                    outFs.Write(hdrBuf, 0, hdrLen);

                    Console.WriteLine("");
                    Console.WriteLine("Hoan tat! " + pakPath +
                                      " (" + outFs.Length.ToString("N0") + " bytes)");
                }
            }
            finally { File.Delete(tempPath); }
        }

        // ----------------------------------------------------------
        //  Helpers
        // ----------------------------------------------------------

        // Doc header table tu cuoi file, tra ve danh sach entry
        static List<PakEntry> ReadEntries(FileStream fs, PackHeader hdr, byte[] key24)
        {
            bool needKey = (hdr.Flags & (FLAG_ENCRYPT | FLAG_ENCRYPT_HDR_ONLY)) != 0;
            // Fallback: neu file co ma hoa nhung chua co key -> thu default password C++
            if (needKey && key24 == null)
                key24 = PakCrypto.DeriveKey(DEFAULT_PASSWORD);

            // Doc header table o cuoi file
            // C++ luu headerSize = da boi so 8 (sau khi pad truoc khi encrypt)
            // => khong can pad them, doc dung headerSize bytes
            int readSize = hdr.HeaderSize;
            fs.Seek(-readSize, SeekOrigin.End);
            byte[] buf = ReadBytes(fs, readSize);

            if (needKey)
            {
                buf = PakCrypto.DecryptHdr(buf, key24);
                // Sau decrypt, trim ve dung HeaderSize goc
                if (buf.Length > hdr.HeaderSize)
                    Array.Resize(ref buf, hdr.HeaderSize);
            }

            // Parse tung entry
            var list = new List<PakEntry>();
            int pos  = 0;
            for (int i = 0; i < hdr.FileNum; i++)
            {
                if (pos + SzFileInfo1 > buf.Length)
                    throw new Exception("Header bi loi tai entry " + i +
                                        " (pos=" + pos + " buf=" + buf.Length + ")");

                FileInfo1 fi1 = StructHelper.FromBytes<FileInfo1>(buf, pos);
                pos += SzFileInfo1;

                // Ten file: null-terminated ASCII
                int nameStart = pos;
                while (pos < buf.Length && buf[pos] != 0) pos++;
                if (pos >= buf.Length)
                    throw new Exception("Ten file khong co null terminator tai entry " + i);
                string name = Encoding.ASCII.GetString(buf, nameStart, pos - nameStart);
                pos++; // bo qua null

                var e = new PakEntry();
                e.Name       = name;
                e.FileOffset = fi1.FileOffset;
                e.Size       = fi1.Size;
                e.CRC        = fi1.CRC;
                list.Add(e);
            }
            return list;
        }

        // Doc chinh xac 'count' byte tu stream, khong qua BinaryReader
        static byte[] ReadBytes(Stream s, int count)
        {
            if (count <= 0) return new byte[0];
            byte[] buf  = new byte[count];
            int    read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n == 0)
                    throw new EndOfStreamException(
                        "Het du lieu: can " + count + " byte, doc duoc " + read);
                read += n;
            }
            return buf;
        }

        static byte[] BuildHeaderTable(List<FileInfo1> infos, List<string> names)
        {
            using (var ms = new MemoryStream())
            {
                for (int i = 0; i < infos.Count; i++)
                {
                    byte[] fi1b = StructHelper.ToBytes(infos[i]);
                    ms.Write(fi1b, 0, fi1b.Length);
                    byte[] nb = Encoding.ASCII.GetBytes(names[i]);
                    ms.Write(nb, 0, nb.Length);
                    ms.WriteByte(0);
                }
                return ms.ToArray();
            }
        }

        static void ValidateHeader(PackHeader hdr)
        {
            if (hdr.Magic != MAGIC)
                throw new Exception("Khong phai XPAK (magic=0x" + hdr.Magic.ToString("X8") + ")");
            // C++ ho tro version 8 va 9; cho phep >= 8 de tuong thich rong hon
            if (hdr.Version < 8)
                throw new Exception("Version khong ho tro: " + hdr.Version + " (can >= 8)");
        }

        static string PadRight(string s, int w)
        {
            if (s == null) s = "";
            return s.Length >= w ? s.Substring(0, w) : s + new string(' ', w - s.Length);
        }
        static string PadLeft(string s, int w)
        {
            if (s == null) s = "";
            return s.Length >= w ? s.Substring(0, w) : new string(' ', w - s.Length) + s;
        }
    }

    // =========================================================
    //  Entry point
    // =========================================================
    class Program
    {
        static void Usage()
        {
            Console.WriteLine("");
            Console.WriteLine("XPAK Tool - Pack/Unpack file .pak dinh dang XPAK");
            Console.WriteLine("================================================");
            Console.WriteLine("");
            Console.WriteLine("  PakTool.exe list   <file.pak> [password]");
            Console.WriteLine("  PakTool.exe unpack <file.pak> [output_dir] [password]");
            Console.WriteLine("  PakTool.exe pack   <input_dir> <output.pak> [options]");
            Console.WriteLine("");
            Console.WriteLine("Options (pack):");
            Console.WriteLine("  --compress              Nen zlib deflate");
            Console.WriteLine("  --encrypt               Ma hoa toan bo (data + header)");
            Console.WriteLine("  --header-only-encrypt   Chi ma hoa header");
            Console.WriteLine("  --password <pass>       Mat khau ma hoa");
            Console.WriteLine("");
            Console.WriteLine("Vi du:");
            Console.WriteLine("  PakTool.exe list data.pak 20210112taozhi");
            Console.WriteLine("  PakTool.exe unpack data.pak ./output 20210112taozhi");
            Console.WriteLine("  PakTool.exe pack ./res data.pak --compress --encrypt --password abc123");
            Console.WriteLine("");
        }

        static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            if (args.Length == 0) { Usage(); return 0; }

            string cmd = args[0].ToLower();
            try
            {
                if (cmd == "list" || cmd == "l")
                {
                    if (args.Length < 2) { Usage(); return 1; }
                    string pass = args.Length >= 3 ? args[2] : null;
                    PakArchive.List(args[1], pass);
                }
                else if (cmd == "unpack" || cmd == "u" || cmd == "x")
                {
                    if (args.Length < 2) { Usage(); return 1; }
                    string pak  = args[1];
                    string dir  = args.Length >= 3 ? args[2]
                                  : Path.Combine(
                                        Path.GetDirectoryName(Path.GetFullPath(pak)),
                                        Path.GetFileNameWithoutExtension(pak));
                    string pass = args.Length >= 4 ? args[3] : null;
                    PakArchive.Unpack(pak, dir, pass);
                }
                else if (cmd == "pack" || cmd == "p" || cmd == "c")
                {
                    if (args.Length < 3) { Usage(); return 1; }
                    string inDir    = args[1];
                    string outPak   = args[2];
                    bool   compress = false;
                    int    encrypt  = 0;
                    string password = null;

                    for (int i = 3; i < args.Length; i++)
                    {
                        string opt = args[i].ToLower();
                        if      (opt == "--compress")              compress = true;
                        else if (opt == "--encrypt")               encrypt = 1;
                        else if (opt == "--header-only-encrypt")   encrypt = 2;
                        else if (opt == "--password" && i + 1 < args.Length)
                            password = args[++i];
                    }
                    PakArchive.Pack(inDir, outPak, compress, encrypt, password);
                }
                else
                {
                    Console.WriteLine("Lenh khong hop le: " + cmd);
                    Usage();
                    return 1;
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("");
                Console.WriteLine("LOI: " + ex.Message);
                return 2;
            }
        }
    }
}
