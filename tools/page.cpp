// file: tools/page.cpp - carve a run of pages out of a client dump into a
// one-section PE so a stock disassembler can read it
//
// The dumps are virtual-layout images: rva == file offset, which no PE tool
// accepts as-is. This writes a minimal AMD64 PE whose single .text section sits
// at the page's original RVA and whose ImageBase is zero, so dumpbin prints
// addresses that are exactly the RVAs we need:
//
//   rbxpage <dump> <rva-hex> <out.exe> [pages]
//   dumpbin /disasm <out.exe>
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

int wmain(int argc, wchar_t** argv) {
    if (argc < 4) {
        wprintf(L"usage: rbxpage <dump> <rva-hex> <out.exe> [pages]\n");
        return 2;
    }
    std::wstring dump = argv[1];
    uint32_t rva = (uint32_t)wcstoull(argv[2], nullptr, 16);
    std::wstring outPath = argv[3];
    uint32_t pages = argc > 4 ? (uint32_t)_wtoi(argv[4]) : 1;
    if (pages < 1) pages = 1;
    if (pages > 1024) pages = 1024;
    rva &= ~0xFFFu;  // section alignment
    uint32_t span = pages * 0x1000;

    std::ifstream in(dump, std::ios::binary);
    if (!in) {
        wprintf(L"cannot open %ls\n", dump.c_str());
        return 1;
    }
    in.seekg(rva);
    std::vector<uint8_t> code(span, 0xCC);
    in.read(reinterpret_cast<char*>(code.data()), span);
    if (in.gcount() <= 0) {
        wprintf(L"rva 0x%X is past end of dump\n", rva);
        return 1;
    }

    std::vector<uint8_t> file(0x400 + span, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    auto& o = nt->OptionalHeader;
    o.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    o.ImageBase = 0;  // addresses print as plain RVAs
    o.SectionAlignment = 0x1000;
    o.FileAlignment = 0x200;
    o.SizeOfImage = rva + span;
    o.SizeOfHeaders = 0x400;
    o.AddressOfEntryPoint = rva;
    o.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    o.NumberOfRvaAndSizes = 16;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::memcpy(sec->Name, ".text\0\0\0", 8);
    sec->Misc.VirtualSize = span;
    sec->VirtualAddress = rva;
    sec->SizeOfRawData = span;
    sec->PointerToRawData = 0x400;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    std::memcpy(file.data() + 0x400, code.data(), span);

    std::ofstream out(outPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        wprintf(L"cannot write %ls\n", outPath.c_str());
        return 1;
    }
    out.write(reinterpret_cast<const char*>(file.data()), (std::streamsize)file.size());
    wprintf(L"wrote %ls: %u page(s) at rva 0x%X..0x%X\n", outPath.c_str(), pages, rva, rva + span);
    return 0;
}
