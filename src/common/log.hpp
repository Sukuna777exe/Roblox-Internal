// file: src/common/log.hpp — shared logging for rbxexec
#pragma once

#include <windows.h>

#include <cstdarg>
#include <string>

namespace rbx::log {

bool init(const std::wstring& file);
void shutdown();
void write(const char* fmt, ...);
void vwrite(const char* fmt, va_list ap);
const std::wstring& file_path();

}  // namespace rbx::log
