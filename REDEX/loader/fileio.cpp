// ---------------------------------------------------------------------------
//  fileio.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  readfile/writefile/delfile/listfiles/clipboard, routed through
//  the loadstring() chunk-name command channel.
// ---------------------------------------------------------------------------

#include "fileio.h"
#include "log.h"

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
//  Workspace resolution.
//
//  The workspace used to be a bare compile-time string; a stale build (or a
//  typo in the macro) then pointed every file operation at a directory that
//  did not exist and writefile() failed with ENOENT.  Resolve it once, create
//  it, and log what was chosen so the next mismatch is visible in the log.
// ---------------------------------------------------------------------------
static std::string g_workspace;
static bool        g_workspace_ready = false;

static bool make_dirs(const fs::path &p)
{
    std::error_code ec;
    fs::create_directories(p, ec);
    if (ec) return false;
    return fs::is_directory(p, ec);
}

const std::string &redex_workspace()
{
    if (g_workspace_ready) return g_workspace;
    g_workspace_ready = true;

    const char *env = ::getenv("REDEX_WORKSPACE");
    const char *home = ::getenv("HOME");
    fs::path ws = (env && *env)
                      ? fs::path(env)
                      : fs::path((home && *home) ? home : "/tmp") / ".redex" /
                            "workspace";
    ws = ws.lexically_normal();

    if (!make_dirs(ws)) {
        fs::path fallback =
            fs::path((home && *home) ? home : "/tmp") / ".redex" / "workspace";
        if (make_dirs(fallback)) ws = fallback.lexically_normal();
    }

    g_workspace = ws.string();
    log_msg("[i] file workspace = %s\n", g_workspace.c_str());
    return g_workspace;
}

std::string redex_ws_path(const std::string &p)
{
    // A NUL would truncate the path at open()/unlink() time while the prefix
    // check above still saw the full string.
    if (p.find('\0') != std::string::npos) return "";

    const fs::path workspace(redex_workspace());
    if (p.empty()) return workspace.string();

    // fs::path::operator/ replaces the left side when the right side is
    // absolute, so an absolute path is accepted only if it is already inside
    // the workspace; the component check below enforces that.
    fs::path target = (workspace / p).lexically_normal();

    auto ws_it = workspace.begin();
    auto ws_end = workspace.end();
    auto t_it = target.begin();
    auto t_end = target.end();

    for (; ws_it != ws_end; ++ws_it, ++t_it) {
        if (t_it == t_end || *ws_it != *t_it) {
            // Path traversal (../../etc/passwd or /etc/passwd).
            return "";
        }
    }

    return target.string();
}

bool redex_extension_blocked(const std::string &p)
{
    const char *allow = ::getenv("REDEX_ALLOW_EXT");
    if (allow && *allow && strcmp(allow, "0") != 0) return false;

    std::string ext = fs::path(p).extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });

    static const char *const blocked[] = {
        ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".com", ".scr",
        ".msi", ".ps1", ".sh",  ".elf",   ".app", ".vbs", ".jar",
    };
    for (const char *b : blocked)
        if (ext == b) return true;
    return false;
}

bool redex_path_is_file(const std::string &p)
{
    struct stat st;
    return !p.empty() && ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool redex_read_whole(const std::string &p, std::string &out)
{
    // File check (you can comment this out if the function is not in the project).
    if (!redex_path_is_file(p)) {
        return false;
    }

    int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) {
        // Log the error so the reason it could not be read is visible.
        std::cerr << "[RedEx Error] Could not open file for reading (" << p << "): " << std::strerror(errno) << std::endl;
        return false;
    }

    out.clear();
    char buf[8192];
    bool success = true;

    while (true) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        
        if (n < 0) {
            // If the operation was interrupted by a system signal (EINTR), retry the read.
            if (errno == EINTR) continue;
            
            std::cerr << "[RedEx Error] Error while reading file (" << p << "): " << std::strerror(errno) << std::endl;
            success = false;
            break;
        }
        
        if (n == 0) {
            // Reached end of file (EOF).
            break;
        }
        
        // Append the read data to the string safely.
        out.append(buf, static_cast<size_t>(n));
    }

    if (::close(fd) < 0) {
        std::cerr << "[RedEx Error] Could not close file after reading: " << std::strerror(errno) << std::endl;
    }

    return success;
}

bool redex_write_whole(const std::string &p, const std::string &data)
{
    if (p.empty()) return false;

    if (redex_extension_blocked(p)) {
        std::cerr << "[RedEx Error] Blocked file extension (" << p << ")"
                  << std::endl;
        return false;
    }

    // Create the parent chain, so writefile("folder/sub/file.txt", ...) works
    // without a separate makefolder() call.
    std::error_code ec;
    fs::path parent = fs::path(p).parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
        if (ec) {
            std::cerr << "[RedEx Error] Could not create directory (" << parent.string()
                      << "): " << ec.message() << std::endl;
            return false;
        }
    }

    // 1. Open the file with safe flags (O_TRUNC clears the old content).
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        std::cerr << "[RedEx Error] Could not open file (" << p << "): " << std::strerror(errno) << std::endl;
        return false;
    }

    size_t off = 0;
    size_t total_size = data.size();

    // 2. Loop that ensures all of the data is written completely.
    while (off < total_size) {
        ssize_t n = ::write(fd, data.data() + off, total_size - off);
        if (n < 0) {
            // Keep writing on interruption (EINTR); bail out on other errors.
            if (errno == EINTR) continue;
            
            std::cerr << "[RedEx Error] Write error (" << p << "): " << std::strerror(errno) << std::endl;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            // write() returned 0 with data left: treat as a hard failure
            // instead of silently claiming success.
            std::cerr << "[RedEx Error] Write did not complete (" << p << ")"
                      << std::endl;
            ::close(fd);
            return false;
        }
        off += (size_t)n;
    }

    // 3. CRITICAL POINT: guarantee the data is not left in RAM but written to
    //    the physical disk/SSD (fsync).
    if (fsync(fd) < 0) {
        std::cerr << "[RedEx Error] Could not synchronize to disk (fsync): " << std::strerror(errno) << std::endl;
        // Even if fsync fails we still try to close the file, but we can treat it as a failure.
    }

    // 4. Close the file safely.
    if (::close(fd) < 0) {
        std::cerr << "[RedEx Error] Could not close file: " << std::strerror(errno) << std::endl;
        return false;
    }

    return true;
}

bool redex_delete_file(const std::string &p)
{
    if (p.empty()) return false;
    if (::unlink(p.c_str()) == 0) return true;
    // Deleting a path that is already gone is the documented no-op.
    return errno == ENOENT;
}

bool redex_list_dir(const std::string &p, std::string &out)
{
    DIR *d = ::opendir(p.c_str());
    if (!d) return false;

    std::vector<std::string> names;
    struct dirent *e;
    while ((e = ::readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        names.push_back(e->d_name);
    }
    ::closedir(d);

    std::sort(names.begin(), names.end());

    out.clear();
    for (const std::string &n : names) {
        out.append(n);
        out.push_back('\n');
    }
    return true;
}

// ---------------------------------------------------------------------------
//  setclipboard: hand the text to the desktop clipboard through whichever
//  helper tool the session provides.  Roblox offers no scriptable clipboard
//  (the CoreScript one is security-limited), and the Lua C API cannot reach
//  one either, so the standard Linux/macOS pipe tools are used, tried in
//  order: wl-copy (Wayland), xclip and xsel (X11), pbcopy (macOS).  The text
//  travels on loadstring()'s chunk (src/srclen), so it stays binary-safe and
//  needs no escaping.  Returns true when a tool accepted it.
// ---------------------------------------------------------------------------
bool redex_set_clipboard(const std::string &text)
{
    static const char *const kTools[][5] = {
        {"wl-copy", NULL, NULL, NULL, NULL},
        {"xclip", "-selection", "clipboard", "-in", NULL},
        {"xsel", "--clipboard", "--input", NULL, NULL},
        {"pbcopy", NULL, NULL, NULL, NULL},
    };
    for (const auto &tool : kTools) {
        int pfd[2];
        if (::pipe(pfd) != 0) continue;
        pid_t pid = ::fork();
        if (pid == 0) {
            // child: stdin = pipe, stdout/stderr quiet, exec the tool
            ::dup2(pfd[0], 0);
            ::close(pfd[0]);
            ::close(pfd[1]);
            int devnull = ::open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                ::dup2(devnull, 1);
                ::dup2(devnull, 2);
                ::close(devnull);
            }
            ::execvp(tool[0], (char *const *)tool);
            ::_exit(127);                       // not installed
        }
        ::close(pfd[0]);
        if (pid < 0) { ::close(pfd[1]); continue; }
        size_t off = 0;
        while (off < text.size()) {
            ssize_t n = ::write(pfd[1], text.data() + off, text.size() - off);
            if (n <= 0) break;
            off += (size_t)n;
        }
        ::close(pfd[1]);
        int st = 0;
        ::waitpid(pid, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return true;
    }
    return false;
}

// Push a Lua string by exploiting luau_load()'s error channel: a blob whose
// first byte is 0 makes the loader push blob[1..] as a string.  That is the
// only "push an arbitrary string" primitive reachable without the Lua API.
void redex_push_via_load(lua_State *L, redex_vmload_t vmload,
                                const std::string &s)
{
    std::string blob;
    blob.reserve(s.size() + 1);
    blob.push_back('\0');
    blob.append(s);
    vmload(L, "=", blob.data(), blob.size(), 0u);
}
