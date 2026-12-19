// file: src/core/executor.hpp — script pipeline: compile -> env -> resume -> results
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "common/config.hpp"
#include "luau/api.hpp"

namespace rbx::ws {
class Socket;
}

namespace rbx::core {

struct Result {
    bool ok = false;
    bool timed_out = false;
    std::string output;
    std::string returns;
    std::string error;

    std::string summary() const;
};

class Executor {
public:
    static Executor& get();

    void configure(const cfg::Config& config);
    void install(luau::lua_State* L, void* callbacks_addr = nullptr);
    void uninstall(luau::lua_State* L);
    void tick(luau::lua_State* main, bool game_thread);

    // drop_on_swap marks a job that is only meaningful on the state it was
    // submitted to (the bind probe). Every other job survives a state swap and
    // runs on the new VM, so a script pasted while the engine is changing
    // places still executes once the new state is bound.
    void submit(std::string source, std::string chunk, std::function<void(Result)> done,
                bool drop_on_swap = false);
    Result run_blocking(const std::string& source, const std::string& chunk, int timeout_ms);
    Result run_file(const std::string& path, int timeout_ms);

    bool installed() const { return installed_.load(); }
    bool ready() const { return ready_.load(); }
    // True while a chunk is executing on the game thread, or a client job is
    // live in a paused-yield state waiting for the next unparked tick. A state
    // swap while this is set would pull the stack out from under lua_resume.
    bool active_script() const {
        return active_.load(std::memory_order_relaxed) != 0 ||
               parked_pending_.load(std::memory_order_relaxed);
    }
    luau::lua_State* main_state() const { return main_; }
    int identity_level() const;
    void set_identity(int level);
    // Repin the postresume slot for the build that was actually loaded. The
    // config value is a fallback; the observed global_State layout wins.
    void set_callbacks_offset(int64_t offset);
    // Declare the captured state live. Used when the caller already holds
    // positive evidence (a real protected VM call crossed the hook) and the
    // struct-offset probe would only be a weaker second opinion.
    void mark_ready(const char* why);
    void dump_state();

public:
    struct JobCtx {
        std::string output;
    };

private:
    Executor() = default;

    struct Job {
        std::string source;
        std::string chunk;
        std::function<void(Result)> done;
        std::chrono::steady_clock::time_point queued;
        bool drop_on_swap = false;
    };

    struct Pending {
        int ref = 0;
        luau::lua_State* thread = nullptr;
        std::string name;
        std::shared_ptr<JobCtx> ctx;
        std::function<void(Result)> done;
        Result result;
        std::chrono::steady_clock::time_point started;
    };

    // One client-path job that survives a park pause. The coroutine stays
    // yielded on its own stack, pinned in the main state's registry by
    // thread_ref; bridge bookkeeping and the completion callback ride along.
    struct ParkedJob {
        enum class Wait {
            Start,     // fresh coroutine, first resume not done yet
            Resume,    // thread yielded by the park interrupt; resume with 0 args
            BridgeOp,  // thread yielded at the bridge op; re-run the bridge loop
            Timer,     // task.wait bridge op: resume with elapsed once wake_at passes
        };
        luau::lua_State* thread = nullptr;
        luau::lua_State* main = nullptr;
        int thread_ref = 0;
        std::string chunk;
        std::function<void(Result)> done;
        Wait wait = Wait::Start;
        int rc = 0;
        int bridge_rounds = 0;
        int bridge_ops = 0;
        std::string http_body;
        size_t http_off = 0;
        bool http_active = false;
        int resp_status = 0;
        std::string resp_status_text;
        std::string resp_headers;
        size_t resp_headers_off = 0;
        bool request_active = false;
        std::chrono::steady_clock::time_point wake_at{};
        std::chrono::steady_clock::time_point wait_started{};
        double wait_secs = 0.0;

        // fs bridge: chunked read/list reuse the http_body/http_off/http_active
        // stream slots (never live at the same time as an HTTP op). A park that
        // lands between a mutating call and its push replays the cached answer
        // instead of writing/appending twice.
        bool fs_active = false;
        std::string fs_kind;       // "read" | "list" | "wsmsg" while streaming
        std::string fs_path;
        std::string fs_done_op;
        std::string fs_done_path;
        bool fs_done_valid = false;
        bool fs_done_result = false;
        std::string fs_done_err;

        // ws bridge: an event popped before a park is cached so the replay
        // returns the same event instead of losing it.
        bool ws_ev_valid = false;
        int ws_ev_kind = 0;        // 1 message, 2 closed, 3 error
        std::string ws_ev_data;
        int ws_ev_code = 0;
    };

    void start_script(luau::lua_State* main, const std::string& source, const std::string& chunk,
                      std::function<void(Result)> done);
    void client_continue();
    void client_step();
    void client_finish(Result r);
    int job_resume(luau::lua_State* thread, luau::lua_State* main, int nargs, bool* interrupted);
    void install_env(luau::lua_State* main);
    void drain(luau::lua_State* main, bool game_thread);
    void collect_pending(luau::lua_State* main);
    bool probe_game(luau::lua_State* main, bool force);
    void run_autoexec(luau::lua_State* main);
    void run_queued(luau::lua_State* main);

    cfg::Config cfg_;
    std::atomic<bool> installed_{false};
    std::atomic<bool> ready_{false};
    std::atomic<int> active_{0};
    std::atomic<bool> parked_pending_{false};
    ParkedJob parked_;
    luau::lua_State* main_ = nullptr;

    std::mutex jobs_mu_;
    std::deque<Job> jobs_;

    std::mutex pending_mu_;
    std::vector<Pending> pending_;

    std::mutex drain_mu_;
    std::atomic<bool> autoexec_ran_{false};
    std::atomic<bool> queue_ran_{false};
    std::atomic<bool> env_installed_{false};
    std::chrono::steady_clock::time_point installed_at_{};
    std::chrono::steady_clock::time_point ready_at_{};
    std::chrono::steady_clock::time_point last_probe_{};

    // WebSocket handles handed to Lua wrappers. Only touched on the game
    // thread (the bridge loop); the sockets' receiver threads own their queues.
    std::unordered_map<int, std::shared_ptr<ws::Socket>> ws_sockets_;
    int ws_next_ = 1;
};

}  // namespace rbx::core
