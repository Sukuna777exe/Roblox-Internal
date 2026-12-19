// file: src/luau/signer/solver.cpp - table load + GF(2) quadratic Solve/Evaluate
// for the 0.751 bytecode trailer signature. Math is byte-for-byte the algorithm
// from RobloxBytecodeSigner-main/src/solver.cpp; only the error path changed
// (return codes instead of exceptions) and the file I/O is plain ifstream on a
// wide path so no std::filesystem static initializers are dragged in.
#include "solver.h"

#include <fstream>
#include <random>
#include <string>

namespace rbx::xsig {

namespace {

int PairIndex(int Left, int Right) {
    return Left + 15 * Right - Right * (Right + 1) / 2 - 1;
}

}  // namespace

bool Solver::ReadTableFile(const wchar_t* Directory, const wchar_t* Name, size_t Count,
                           std::vector<Bits>& Out, std::string& Error) {
    std::wstring Path = Directory;
    Path += L"\\";
    Path += Name;

    std::ifstream File(Path.c_str(), std::ios::binary | std::ios::ate);
    if (!File) {
        Error = "cannot open table";
        return false;
    }
    const std::streamoff Size = File.tellg();
    if (Size != static_cast<std::streamoff>(Count * 16)) {
        Error = "table size mismatch";
        return false;
    }
    File.seekg(0);
    Out.assign(Count, Bits{});
    for (size_t Index = 0; Index < Count; ++Index) {
        uint8_t Bytes[16]{};
        if (!File.read(reinterpret_cast<char*>(Bytes), sizeof(Bytes))) {
            Error = "truncated table";
            return false;
        }
        Bits& Value = Out[Index];
        // Entries are 16 bytes on disk but carry only 96 bits: Low = bytes 0..7,
        // High = bytes 8..11. Bytes 12..15 are padding and must be ignored.
        for (int Byte = 0; Byte < 8; ++Byte)
            Value.Low |= uint64_t(Bytes[Byte]) << (Byte * 8);
        for (int Byte = 0; Byte < 4; ++Byte)
            Value.High |= uint64_t(Bytes[Byte + 8]) << (Byte * 8);
    }
    return true;
}

bool Solver::Load(const wchar_t* Directory, std::string& Error) {
    m_Loaded = false;

    std::vector<Bits> Constant;
    if (!ReadTableFile(Directory, L"signature-constant.bin", 1, Constant, Error)) {
        Error = "signature-constant.bin: " + Error;
        return false;
    }
    m_Constant = Constant.front();
    if (!ReadTableFile(Directory, L"signature-linear-a.bin", 4096, m_LinearA, Error)) {
        Error = "signature-linear-a.bin: " + Error;
        return false;
    }
    if (!ReadTableFile(Directory, L"signature-linear-b.bin", 4096, m_LinearB, Error)) {
        Error = "signature-linear-b.bin: " + Error;
        return false;
    }
    if (!ReadTableFile(Directory, L"signature-quadratic.bin", 245760, m_Table, Error)) {
        Error = "signature-quadratic.bin: " + Error;
        return false;
    }

    m_Quadratic.assign(128 * 128, Bits{});
    for (int Left = 0; Left < 128; ++Left) {
        m_Linear[Left] = ByteTerm(Left / 8, uint8_t(1 << (Left % 8)));
        for (int Right = 0; Right < Left; ++Right) {
            Bits Coefficient;
            if (Left / 8 == Right / 8)
                Coefficient = ByteTerm(Left / 8, uint8_t((1 << (Left % 8)) | (1 << (Right % 8)))) ^
                              m_Linear[Left] ^ m_Linear[Right];
            else
                Coefficient =
                    m_Table[(PairIndex(Left / 8, Right / 8) * 8 + 7 - Left % 8) * 256 +
                            (1 << (Right % 8))];

            m_Quadratic[Left * 128 + Right] = Coefficient;
            m_Quadratic[Right * 128 + Left] = Coefficient;
        }
    }

    std::mt19937_64 Random(0xa17e);
    for (int Index = 0; Index < 64; ++Index) {
        const Bits Value{Random(), Random()};
        if (!(Evaluate(Value) == Polynomial(Value))) {
            Error = "tables do not match the quadratic model";
            return false;
        }
    }
    if (!Prepare(Error)) return false;
    m_Loaded = true;
    return true;
}

Bits Solver::ByteTerm(int Index, uint8_t Value) const {
    return Value ? m_LinearA[Index * 256 + Value] ^ m_LinearB[Index * 256 + Value] : Bits{};
}

Bits Solver::Evaluate(Bits Value) const {
    std::array<uint8_t, 16> Bytes{};
    for (int Index = 0; Index < 16; ++Index)
        Bytes[Index] = uint8_t((Index < 8 ? Value.Low : Value.High) >> ((Index & 7) * 8));

    Bits Result = m_Constant;
    for (int Left = 0; Left < 16; ++Left) {
        Result ^= ByteTerm(Left, Bytes[Left]);
        for (int Right = 0; Right < Left; ++Right) {
            if (!Bytes[Right]) continue;
            for (int Bit = 0; Bit < 8; ++Bit) {
                if (Bytes[Left] & (128 >> Bit))
                    Result ^= m_Table[(PairIndex(Left, Right) * 8 + Bit) * 256 + Bytes[Right]];
            }
        }
    }
    return Result;
}

Bits Solver::Polynomial(Bits Value) const {
    Bits Result = m_Constant;
    for (int Left = 0; Left < 128; ++Left) {
        if (!Value.Test(Left)) continue;
        Result ^= m_Linear[Left];
        for (int Right = 0; Right < Left; ++Right) {
            if (Value.Test(Right)) Result ^= m_Quadratic[Left * 128 + Right];
        }
    }
    return Result;
}

bool Solver::Prepare(std::string& Error) {
    Basis Images;
    for (int Step = 0; Step < 16 && Images.Count < 96; ++Step) {
        std::vector<Bits> Projected(m_Quadratic.size());
        for (size_t Index = 0; Index < Projected.size(); ++Index)
            Projected[Index] = Images.Reduce(m_Quadratic[Index]);

        Basis Equations;
        for (int Output = 0; Output < 96; ++Output) {
            for (int Left = 0; Left < 128; ++Left) {
                Bits Row;
                for (int Right = 0; Right < 128; ++Right) {
                    if (Projected[Left * 128 + Right].Test(Output)) Row.Set(Right);
                }
                Equations.Insert(Row);
            }
        }

        const auto Kernel = Equations.Kernel();
        Basis Expanded = Images;
        Layer Current;
        Current.Previous = Images;
        for (Bits Direction : Kernel) {
            Bits Image = Polynomial(Direction) ^ m_Constant;
            Expanded.Insert(Image);
            Image = Images.Reduce(Image);
            while (!Image.Empty()) {
                const int Pivot = Image.Top();
                if (Current.Images[Pivot].Empty()) {
                    Current.Images[Pivot] = Image;
                    Current.Directions[Pivot] = Direction;
                    break;
                }
                Image ^= Current.Images[Pivot];
                Direction ^= Current.Directions[Pivot];
            }
        }

        if (Expanded.Count <= Images.Count) {
            Error = "table structure does not admit the expected inversion";
            return false;
        }
        m_Layers.push_back(std::move(Current));
        Images = Expanded;
    }
    if (Images.Count != 96) {
        Error = "incomplete signature image";
        return false;
    }
    return true;
}

bool Solver::Solve(Bits Target, Bits& Out, std::string& Error) const {
    if (!m_Loaded) {
        Error = "solver not loaded";
        return false;
    }
    if (Target.High >> 32) {
        Error = "target exceeds 96 bits";
        return false;
    }
    Bits Value;
    for (auto It = m_Layers.rbegin(); It != m_Layers.rend(); ++It) {
        Bits Remaining = It->Previous.Reduce(Target ^ Polynomial(Value));
        for (int Pivot = 95; Pivot >= 0; --Pivot) {
            if (Remaining.Test(Pivot)) {
                Remaining ^= It->Images[Pivot];
                Value ^= It->Directions[Pivot];
            }
        }
        if (!Remaining.Empty()) {
            Error = "target is outside the layer image";
            return false;
        }
    }
    if (!(Evaluate(Value) == Target)) {
        Error = "signature preimage verification failed";
        return false;
    }
    Out = Value;
    return true;
}

}  // namespace rbx::xsig
