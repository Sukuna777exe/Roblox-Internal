#pragma once
#include <string>

namespace rbx::content {

bool publish(const std::wstring& src, std::wstring& out_url, std::string& err);
std::wstring newest_version_dir();

} // namespace rbx::content
