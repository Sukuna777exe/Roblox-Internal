#pragma once
#include <memory>
#include <string>

namespace rbx::ws {
struct ParsedUrl {
    bool secure = false;
    std::wstring host;
    unsigned short port = 0;
    std::wstring path;
};
struct Event {
    enum class Kind { Message, Closed, Error };
    Kind kind = Kind::Error;
    std::string data;
    int code = 0;
};
class Socket {
public:
    static std::shared_ptr<Socket> connect(const std::string& url, std::string& err);
    ~Socket();
    bool send_text(const std::string& data, std::string& err);
    bool close(int code, const std::string& reason, std::string& err);
    bool poll(Event& ev);
    bool is_open() const;
private:
    Socket();
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
bool parse_url(const std::string& url, ParsedUrl& out, std::string& err);
}
