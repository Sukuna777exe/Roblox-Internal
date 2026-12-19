// file: src/luau/signer/solver.h - 128-bit GF(2) quadratic map for the 0.751
// bytecode trailer signature (Evaluate/Solve over the stock 0.742/0.751 tables).
// Derived from RobloxBytecodeSigner's solver.cpp; rewritten to report failure
// through return values instead of C++ exceptions, because rbxexec.dll is
// manual-mapped and a throw out of an unregistered image cannot be unwound.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace rbx::xsig {

struct Bits {
    uint64_t Low = 0;
    uint64_t High = 0;

    bool Test(int Index) const;
    void Set(int Index);
    int Top() const;
    bool Empty() const;
    Bits& operator^=(Bits Other);
    friend Bits operator^(Bits Left, Bits Right);
    bool operator==(const Bits&) const = default;
};

class Basis {
  public:
    std::array<Bits, 128> Rows{};
    int Count = 0;

    void Insert(Bits Value);
    Bits Reduce(Bits Value) const;
    std::vector<Bits> Kernel() const;
};

class Solver {
  public:
    // Reads the four tables from `Directory` (wide path, no std::filesystem),
    // builds the quadratic model and the inversion layers. Returns false with
    // `Error` set when a table is missing/malformed or the model fails its
    // self-check.
    bool Load(const wchar_t* Directory, std::string& Error);

    Bits Evaluate(Bits Value) const;
    bool Solve(Bits Target, Bits& Out, std::string& Error) const;

  private:
    struct Layer {
        Basis Previous;
        std::array<Bits, 96> Images{};
        std::array<Bits, 96> Directions{};
    };

    Bits Polynomial(Bits Value) const;
    Bits ByteTerm(int Index, uint8_t Value) const;
    bool Prepare(std::string& Error);
    bool ReadTableFile(const wchar_t* Directory, const wchar_t* Name, size_t Count,
                       std::vector<Bits>& Out, std::string& Error);

    bool m_Loaded = false;
    Bits m_Constant;
    std::vector<Bits> m_LinearA;
    std::vector<Bits> m_LinearB;
    std::vector<Bits> m_Table;
    std::array<Bits, 128> m_Linear{};
    std::vector<Bits> m_Quadratic;
    std::vector<Layer> m_Layers;
};

}  // namespace rbx::xsig
