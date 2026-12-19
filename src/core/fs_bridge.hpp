#pragma once
#include <filesystem>
#include <string>
#include <vector>

namespace rbx::fsbridge {
void set_root(const std::wstring& root);
const std::wstring& root();
bool resolve(const std::string& rel, std::filesystem::path& out, std::string& err);
bool write_file(const std::string& rel, const std::string& data, std::string& err);
bool append_file(const std::string& rel, const std::string& data, std::string& err);
bool read_file(const std::string& rel, std::string& out, std::string& err);
bool is_file(const std::string& rel, bool& out, std::string& err);
bool is_folder(const std::string& rel, bool& out, std::string& err);
bool delete_file(const std::string& rel, std::string& err);
bool delete_folder(const std::string& rel, std::string& err);
bool make_folder(const std::string& rel, std::string& err);
bool list_dir(const std::string& rel, std::vector<std::string>& out, std::string& err);
}
