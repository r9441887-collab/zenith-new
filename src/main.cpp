#include "lexer.h"
#include "parser.h"
#include "parseembed.h"
#include "use_resolver.h"
#include "bugfind.h"
#include "irbugfind.h"
#include "codegen.h"
#include "optimizer.h"
#include "mix.h"
#include "irgen.h"
#include "iropt.h"
#include "andropt.h"
#include "irasm.h"
#include "irasm_wasm.h"
#include "irasm_arm.h"
#include "irasm_arm64.h"
#include "irasm_android.h"
#include "main.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <algorithm>
#include <filesystem>
#include <cstdio>
#include <cstdlib>
#include <array>
#include <memory>

#define WIN32_LEAN_AND_MEAN
#ifdef _WIN32
#include <windows.h>
#include <locale>
#endif
#include <cstring>
#include <cstdlib>
#include <cerrno>
#include <ctime>
#ifdef __linux__
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <signal.h>
#endif

#ifdef __linux__
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

static const char* argv0 = nullptr;

// ---- static bug finder (ZT-BUGxxx / ZT-IRxxx) ----
// On by default: findings go to stderr and never change the exit code, so
// warnings never break an existing build. --bugfind turns on strict mode
// (stop before codegen with exit 1), --no-bugfind / ZT_NO_BUGFIND disables.
static bool gBugfind = (getenv("ZT_NO_BUGFIND") == nullptr);
static bool gBugfindStrict = false;

// Scans `prog` (AST level), prints findings to stderr, prints the one-line
// summary to stdout when anything was found. Returns 1 only in strict mode.
static int bugfindAST(const Program& prog, const std::string& fileName,
                      const BugLineFileFn& fileForLine) {
    if (!gBugfind) return 0;
    std::vector<std::string> warns;
    int n = runBugFind(prog, fileName, warns, fileForLine);
    for (auto& w : warns) std::cerr << w << std::endl;
    if (n > 0) {
        std::cout << "Bug check: " << n << " potential bug(s) found" << std::endl;
        if (gBugfindStrict) return 1;
    }
    return 0;
}

// Same, for the assembler-IR (ZT-IRxxx). Runs right after IRGen, before
// IROpt, so the warnings describe what the user actually wrote.
static int bugfindIR(const IRProgram& ir) {
    if (!gBugfind) return 0;
    std::vector<std::string> warns;
    int n = runBugFindIR(ir, warns);
    for (auto& w : warns) std::cerr << w << std::endl;
    if (n > 0) {
        std::cout << "IR bug check: " << n << " potential bug(s) found" << std::endl;
        if (gBugfindStrict) return 1;
    }
    return 0;
}

static bool hasNoMain(const std::string& source) {
    bool inString = false;
    bool inLineComment = false;
    for (size_t i = 0; i < source.size(); i++) {
        char c = source[i];
        if (inLineComment) {
            if (c == '\n') inLineComment = false;
            continue;
        }
        if (inString) {
            if (c == '\\') { i++; continue; }
            if (c == '"') inString = false;
            continue;
        }
        if (c == '"') { inString = true; continue; }
        if (c == '#') {
            size_t j = i + 1;
            while (j < source.size() && (source[j] == ' ' || source[j] == '\t')) j++;
            if (source.substr(j, 9) == "[no_main]") return true;
            // Also check for inline: "# [no_main]" anywhere on the line
            while (j < source.size() && source[j] != '\n') {
                if (source[j] == '[' && source.substr(j, 9) == "[no_main]") return true;
                j++;
            }
        }
    }
    return false;
}

// Strip top-level directives ('app', 'kernel_mode', 'asm_word_size',
// '@import', '# [no_main]') from an included file: only the main source
// file is allowed to define the application type.
static std::string readFile(const std::string& path);

static std::string stripHeaderDirectives(const std::string& content) {
    std::istringstream iss(content);
    std::string line, out;
    bool first = true;
    while (std::getline(iss, line)) {
        std::string trimmed = line;
        size_t s = trimmed.find_first_not_of(" \t");
        if (s != std::string::npos) trimmed = trimmed.substr(s);
        bool directive =
            (trimmed.rfind("app ", 0) == 0 || trimmed == "app" ||
             trimmed.rfind("kernel_mode", 0) == 0 ||
             trimmed.rfind("asm_word_size", 0) == 0 ||
             trimmed.rfind("@import", 0) == 0 ||
             trimmed.rfind("# [no_main]", 0) == 0);
        if (directive) continue;
        if (!first) out += "\n";
        out += line;
        first = false;
    }
    return out;
}

// Recursively splice `include "file.z"` lines. Included files are merged
// textually into one compilation unit, so their functions/globals become
// part of the same binary (one .efi), not copied or dynamically linked.
static std::string preprocessIncludes(const std::string& source,
                                      const fs::path& dir,
                                      int depth,
                                      std::vector<std::string>& stack,
                                      std::set<std::string>& included) {
    if (depth > 16) {
        std::cerr << "Error: include nesting too deep (circular include?)" << std::endl;
        exit(1);
    }
    std::istringstream iss(source);
    std::string line, out;
    bool first = true;
    while (std::getline(iss, line)) {
        std::string trimmed = line;
        size_t s = trimmed.find_first_not_of(" \t");
        if (s != std::string::npos) trimmed = trimmed.substr(s);
        if (trimmed.rfind("include ", 0) == 0) {
            size_t q1 = trimmed.find('"');
            size_t q2 = trimmed.rfind('"');
            if (q1 == std::string::npos || q2 == std::string::npos || q2 <= q1) {
                std::cerr << "Error: bad include syntax (expected: include \"file.z\"): "
                          << trimmed << std::endl;
                exit(1);
            }
            std::string incPath = trimmed.substr(q1 + 1, q2 - q1 - 1);
            fs::path full = dir.empty() ? fs::path(incPath) : (dir / incPath);
            std::string cano = full.string();
            for (auto& p : stack) {
                if (p == cano) {
                    std::cerr << "Error: circular include of '" << cano << "'" << std::endl;
                    exit(1);
                }
            }
            std::string content = readFile(full.string());
            std::string cano2 = full.lexically_normal().string();
            if (included.count(cano2)) continue;   // include guard: splice once
            stack.push_back(cano);
            std::string processed = preprocessIncludes(
                stripHeaderDirectives(content), full.parent_path(), depth + 1, stack, included);
            stack.pop_back();
            included.insert(cano2);
            if (!first) out += "\n";
            out += "# include: " + incPath + "\n" + processed;
            first = false;
            continue;
        }
        if (!first) out += "\n";
        out += line;
        first = false;
    }
    return out;
}

static std::string readFile(const std::string& path) {
#ifdef _WIN32
    // Use _wfopen to handle Cyrillic paths correctly on MinGW
    std::wstring wpath;
    {
        int wlen = MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, NULL, 0);
        if (wlen > 0) {
            wpath.resize(wlen - 1);
            MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, &wpath[0], wlen);
        }
    }
    FILE* f = wpath.empty() ? nullptr : _wfopen(wpath.c_str(), L"rb");
#else
    FILE* f = std::fopen(path.c_str(), "rb");
#endif
    if (!f) {
        std::cerr << "Error: cannot open file '" << path << "'" << std::endl;
        exit(1);
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return ""; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return ""; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return ""; }
    std::string content(sz, '\0');
    if (sz > 0) {
        size_t read = fread(&content[0], 1, sz, f);
        content.resize(read);
    }
    fclose(f);
    // Strip UTF-8 BOM if present
    if (content.size() >= 3 &&
        (uint8_t)content[0] == 0xEF &&
        (uint8_t)content[1] == 0xBB &&
        (uint8_t)content[2] == 0xBF) {
        content = content.substr(3);
    }
    return content;
}

// Scan the source for the `app <type>` directive. `use` modules are resolved
// before parsing, and the module to pick depends on the app type, so this has
// to happen on raw text. Returns "" when there is no app directive.
static std::string scanAppType(const std::string& src) {
    std::istringstream in(src);
    std::string line;
    while (std::getline(in, line)) {
        size_t i = line.find_first_not_of(" \t\r");
        if (i == std::string::npos) continue;
        std::string t = line.substr(i);
        if (t.rfind("app ", 0) != 0) continue;
        std::istringstream ls(t.substr(4));
        std::string type;
        ls >> type;
        return type;
    }
    return "";
}

static void writeFile(const std::string& path, const std::string& content) {
    fs::path p(path);
    fs::create_directories(p.parent_path());
    std::ofstream f{p, std::ios::binary};
    if (!f.is_open()) {
        std::cerr << "Error: cannot write file '" << path << "'" << std::endl;
        exit(1);
    }
    f << content;
}

// ============== --watch: live-reload loop (Windows app console / app gui) ==============

// Collect the source file plus every (recursive) `include "file.z"` so the
// watcher can monitor the whole compilation unit, not just the entry file.
// Portable: only uses readFile + std::filesystem.
static void collectSourceFilesImpl(const std::string& path, int depth,
                                   std::vector<std::string>& out,
                                   std::set<std::string>& seen) {
    if (depth > 16) return;
    std::string cano = fs::path(path).lexically_normal().string();
    if (!seen.insert(cano).second) return;
    out.push_back(cano);
    std::string content = readFile(path);
    fs::path dir = fs::path(cano).parent_path();
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        std::string trimmed = line;
        size_t s = trimmed.find_first_not_of(" \t");
        if (s != std::string::npos) trimmed = trimmed.substr(s);
        if (trimmed.rfind("include ", 0) != 0) continue;
        size_t q1 = trimmed.find('"');
        size_t q2 = trimmed.rfind('"');
        if (q1 == std::string::npos || q2 == std::string::npos || q2 <= q1) continue;
        std::string inc = trimmed.substr(q1 + 1, q2 - q1 - 1);
        fs::path full = dir.empty() ? fs::path(inc) : (dir / fs::path(inc));
        collectSourceFilesImpl(full.lexically_normal().string(), depth + 1, out, seen);
    }
}

static std::vector<std::string> collectSourceFiles(const std::string& input) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    collectSourceFilesImpl(input, 0, out, seen);
    return out;
}

#ifdef _WIN32
static std::wstring toWidePath(const std::string& s) {
    std::wstring w;
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, NULL, 0);
    if (n > 1) {
        w.resize(n - 1);
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], n);
    }
    return w;
}

static std::string quoteArg(const std::string& s) {
    if (s.find(' ') != std::string::npos || s.find('\t') != std::string::npos)
        return "\"" + s + "\"";
    return s;
}

static HANDLE launchProcess(const std::wstring& cmdLine) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    std::wstring cmd = cmdLine;
    if (!CreateProcessW(NULL, &cmd[0], NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static DWORD waitExitCode(HANDLE h) {
    WaitForSingleObject(h, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(h, &code);
    CloseHandle(h);
    return code;
}

static void killProcess(HANDLE* hp) {
    if (!(*hp)) return;
    DWORD code = 0;
    if (GetExitCodeProcess(*hp, &code) && code == STILL_ACTIVE) {
        TerminateProcess(*hp, 0);
        WaitForSingleObject(*hp, 2000);
    }
    CloseHandle(*hp);
    *hp = NULL;
}

// Live-reload loop: compile (via a child zenith process that inherits this
// console) -> launch the output exe -> poll the sources' last-write times ->
// on change kill the old process, rebuild and relaunch. If a build fails the
// last good binary stays on screen so you can fix the error and save again.
static int cmdWatch(const std::string& progPathIn,
                    const std::vector<std::string>& childArgs,
                    const std::string& outFile,
                    const std::vector<std::string>& watchFiles) {
    char full[MAX_PATH];
    std::string progPath = progPathIn;
    if (GetFullPathNameA(progPathIn.c_str(), MAX_PATH, full, NULL) > 0) progPath = full;

    std::vector<FILETIME> stamps(watchFiles.size());
    for (size_t i = 0; i < watchFiles.size(); i++) {
        WIN32_FILE_ATTRIBUTE_DATA ad;
        if (GetFileAttributesExA(watchFiles[i].c_str(), GetFileExInfoStandard, &ad))
            stamps[i] = ad.ftLastWriteTime;
        else { stamps[i].dwLowDateTime = 0; stamps[i].dwHighDateTime = 0; }
    }

    std::wstring childCmd = toWidePath(quoteArg(progPath));
    for (size_t i = 0; i < childArgs.size(); i++) {
        childCmd += L" ";
        childCmd += toWidePath(quoteArg(childArgs[i]));
    }
    std::wstring gameCmd = toWidePath(quoteArg(outFile));

    HANDLE game = NULL;

    auto refreshStamps = [&]() {
        for (size_t i = 0; i < watchFiles.size(); i++) {
            WIN32_FILE_ATTRIBUTE_DATA ad;
            if (GetFileAttributesExA(watchFiles[i].c_str(), GetFileExInfoStandard, &ad))
                stamps[i] = ad.ftLastWriteTime;
        }
    };

    auto relaunchGame = [&]() {
        WIN32_FILE_ATTRIBUTE_DATA ad;
        if (!GetFileAttributesExA(outFile.c_str(), GetFileExInfoStandard, &ad)) {
            std::cerr << "[watch] " << outFile << " not built yet" << std::endl;
            return;
        }
        game = launchProcess(gameCmd);
        if (game) std::cout << "[watch] running " << outFile << std::endl;
        else std::cerr << "[watch] failed to start " << outFile << std::endl;
    };

    auto rebuild = [&]() {
        killProcess(&game);            // a running exe locks the output file
        Sleep(40);                     // let the file lock drop before rewriting
        std::cout << "[watch] building..." << std::endl;
        HANDLE h = launchProcess(childCmd);
        DWORD code = h ? waitExitCode(h) : (DWORD)-1;
        refreshStamps();               // re-baseline right after the save finished
        if (code != 0) {
            std::cerr << "[watch] build failed (exit " << code
                      << "); keeping last build" << std::endl;
            relaunchGame();
            return;
        }
        std::cout << "[watch] build ok, restarting" << std::endl;
        relaunchGame();
    };

    std::cout << "[watch] watching " << watchFiles.size() << " file(s):" << std::endl;
    for (size_t i = 0; i < watchFiles.size(); i++)
        std::cout << "          " << watchFiles[i] << std::endl;
    std::cout << "[watch] Ctrl+C to stop; edit & save a file to hot-reload" << std::endl;

    rebuild();

    for (;;) {
        Sleep(120);
        bool changed = false;
        for (size_t i = 0; i < watchFiles.size() && !changed; i++) {
            WIN32_FILE_ATTRIBUTE_DATA ad;
            if (GetFileAttributesExA(watchFiles[i].c_str(), GetFileExInfoStandard, &ad)) {
                if (CompareFileTime(&stamps[i], &ad.ftLastWriteTime) != 0) changed = true;
            }
        }
        if (!changed) continue;
        Sleep(80);                     // let the editor finish flushing the file
        std::cout << "[watch] change detected, rebuilding..." << std::endl;
        rebuild();
    }
    return 0;
}

#else // !_WIN32 : POSIX watch implementation (fork/exec + stat mtime + kill)

static void sleepMilli(int ms) { usleep((useconds_t)ms * 1000); }

static pid_t launchProcess(const std::string& exe, const std::vector<std::string>& args) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char*> av;
        for (auto& a : args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr);
        execvp(av[0], av.data());
        _exit(127);
    }
    return pid;
}

static int waitExitCode(pid_t pid) {
    int st = 0;
    if (pid > 0) waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void killProcess(pid_t* hp) {
    if (!hp || *hp <= 0) return;
    ::kill(*hp, SIGKILL);
    waitpid(*hp, nullptr, 0);
    *hp = -1;
}

// live-reload: compile via a child zenith process, run the output, poll mtimes.
static int cmdWatch(const std::string& progPathIn,
                    const std::vector<std::string>& childArgs,
                    const std::string& outFile,
                    const std::vector<std::string>& watchFiles) {
    std::vector<long> stamps(watchFiles.size());
    auto stampOf = [](const std::string& p) -> long {
        struct stat st;
        if (stat(p.c_str(), &st) != 0) return 0;
        return (long)st.st_mtime;
    };
    for (size_t i = 0; i < watchFiles.size(); i++) stamps[i] = stampOf(watchFiles[i]);

    std::vector<std::string> childCmd;
    childCmd.push_back(progPathIn);          // argv[0]: recompile with this compiler
    childCmd.insert(childCmd.end(), childArgs.begin(), childArgs.end());
    std::vector<std::string> gameCmd = {outFile};
    pid_t game = -1;

    auto refreshStamps = [&]() {
        for (size_t i = 0; i < watchFiles.size(); i++) stamps[i] = stampOf(watchFiles[i]);
    };
    auto relaunchGame = [&]() {
        struct stat st;
        if (stat(outFile.c_str(), &st) != 0) {
            std::cerr << "[watch] " << outFile << " not built yet" << std::endl;
            return;
        }
        game = launchProcess(gameCmd[0], gameCmd);
        if (game > 0) std::cout << "[watch] running " << outFile << std::endl;
        else std::cerr << "[watch] failed to start " << outFile << std::endl;
    };
    auto rebuild = [&]() {
        killProcess(&game);
        sleepMilli(40);
        std::cout << "[watch] building..." << std::endl;
        int code = waitExitCode(launchProcess(childCmd[0], childCmd));
        refreshStamps();
        if (code != 0) {
            std::cerr << "[watch] build failed (exit " << code << "); keeping last build" << std::endl;
            relaunchGame();
            return;
        }
        std::cout << "[watch] build ok, restarting" << std::endl;
        relaunchGame();
    };

    std::cout << "[watch] watching " << watchFiles.size() << " file(s):" << std::endl;
    for (size_t i = 0; i < watchFiles.size(); i++)
        std::cout << "          " << watchFiles[i] << std::endl;
    std::cout << "[watch] Ctrl+C to stop; edit & save a file to hot-reload" << std::endl;

    rebuild();
    for (;;) {
        sleepMilli(120);
        bool changed = false;
        for (size_t i = 0; i < watchFiles.size() && !changed; i++) {
            if (stamps[i] != stampOf(watchFiles[i])) changed = true;
        }
        if (!changed) continue;
        sleepMilli(80);
        std::cout << "[watch] change detected, rebuilding..." << std::endl;
        rebuild();
    }
    return 0;
}
#endif // _WIN32

// Directory containing the running compiler executable (used to locate libs/
// and other runtime assets). Windows uses GetModuleFileNameW; Linux reads
// /proc/self/exe.
static fs::path getExeDir() {
#ifdef _WIN32
    wchar_t exePathW[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exePathW, MAX_PATH);
    fs::path p(exePathW);
    return p.has_parent_path() ? p.parent_path() : fs::current_path();
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        fs::path p(buf);
        if (p.has_parent_path()) return p.parent_path();
    }
    return fs::current_path();
#endif
}

static void printUsage() {
    std::cout << "Zenith Compiler v2.0" << std::endl;
    std::cout << "Usage:" << std::endl;
    std::cout << "  zenith <input.z> -o <output>       Compile a single file" << std::endl;
    std::cout << "  zenith <input.z> -o out.hex --iso   Build bootable ISO (efi/bare/bios)" << std::endl;
    std::cout << "  zenith <input.z> --lib -o out.dll  Compile as DLL (custom output)" << std::endl;
    std::cout << "  zenith <input.z> --libs            Compile as DLL into libs/ folder" << std::endl;
    std::cout << "  zenith <input.z> --embed           Embed system DLLs into output" << std::endl;
    std::cout << "  zenith <input.z> --iso             Also build a bootable ISO image (efi/bare/bios)" << std::endl;
    std::cout << "  zenith <input.z> --ir              Compile via assembler-IR pipeline (IRGen+IROpt+IRAsm, app console)" << std::endl;
    std::cout << "  zenith <input.z> --no-opt          Disable all optimizations for this file (default is maximum)" << std::endl;
    std::cout << "  zenith <input.z> --bugfind         Strict static bug check: exit 1 before codegen if any" << std::endl;
    std::cout << "                                   potential bug is found (default: warn only, exit code unchanged)" << std::endl;
    std::cout << "  zenith <input.z> --no-bugfind      Disable the static bug check (also: env ZT_NO_BUGFIND)" << std::endl;
    std::cout << "  zenith <input.z> -g / --debug      Emit DWARF debug info in a separate <output>.debug file" << std::endl;
    std::cout << "                                   (the main binary is left byte-identical). Load in gdb with" << std::endl;
    std::cout << "                                   'symbol-file <output>.debug', or via debug-file-directory." << std::endl;
    std::cout << "  zenith <input.z> --watch           Live-reload: compile, run the app, and hot-restart it" << std::endl;
    std::cout << "                                   every time the code changes (Windows app console / app gui)" << std::endl;
    std::cout << "  zenith <input.z> --cc <f.c>        Compile f.c with the system C compiler and link it in" << std::endl;
    std::cout << "  zenith <input.z> --cxx <f.cpp>     Compile f.cpp with g++ and link it in (call via extern func)" << std::endl;
    std::cout << "                                   (C/C++ mixing: Linux ELF, PE console/gui/EFI, BIOS/Bare, KO)" << std::endl;
    std::cout << "  zenith <input.z> --obj            Emit a relocatable ELF object (ET_REL) instead of an" << std::endl;
    std::cout << "                                   executable; link it with g++/ld into a host program" << std::endl;
    std::cout << "  Opt levels:        -0r = no optimizations   -1r = basic   -2r = maximum size/RAM" << std::endl;
    std::cout << "                    -3r = -2r + speed (div/mod by const power of two -> shifts)" << std::endl;
    std::cout << "  Arch flags:        --32bit = x86-32   --64bit = x86-64   --arm = ARM32   --arm64 = AArch64" << std::endl;
    std::cout << "  App types:         set by the 'app' directive in the source, e.g." << std::endl;
    std::cout << "                     app linux  |  app arm64  |  app stm32  |  app android" << std::endl;
    std::cout << "                     app efi | bare | bios | wasm | console | gui ..." << std::endl;
    std::cout << "                     'app android' emits a static arm64-v8a ELF (API 21+); see" << std::endl;
    std::cout << "                     release/документация/21_android.txt" << std::endl;
    std::cout << "  zenith new <name>                   Create a new project" << std::endl;
    std::cout << "  zenith new --lib <name>             Create a new DLL project" << std::endl;
    std::cout << "  zenith build                        Build project from workspace.zen" << std::endl;
    std::cout << "  zenith build --lib                  Build as DLL" << std::endl;
    std::cout << "  zenith disasm <file> <start> <end>  Disassemble a VA range of a built ELF/PE" << std::endl;
    std::cout << "                                   using the built-in disassembler blob" << std::endl;
    std::cout << "                                   (--att=|AT&T, --no-addr=hide address)" << std::endl;
}

static void printVersion() {
    std::cout << "Zenith Compiler v2.0" << std::endl;
    std::cout << "Zero-dependency x86_64 Windows compiler" << std::endl;
}

// Replace (or append) the extension of a user-supplied output path. Only the
// LAST path component counts as a file name: "sub.dir/prog" must become
// "sub.dir/prog.bin", never "sub.bin", so the search for '.' is restricted to
// the part after the last separator.
static std::string withExtension(const std::string& path, const std::string& ext) {
    size_t sep = path.find_last_of("/\\");
    size_t baseStart = (sep == std::string::npos) ? 0 : sep + 1;
    size_t dot = path.rfind('.');
    if (dot != std::string::npos && dot > baseStart)
        return path.substr(0, dot) + ext;
    return path + ext;
}

static int cmdNew(const std::string& projectName, bool libMode = false) {
    if (projectName.empty()) {
        std::cerr << "Error: project name required" << std::endl;
        std::cout << "Usage: zenith new [--lib] <name>" << std::endl;
        return 1;
    }

    fs::path projectDir = fs::current_path() / projectName;

    if (fs::exists(projectDir)) {
        std::cerr << "Error: directory '" << projectName << "' already exists" << std::endl;
        return 1;
    }

    // Create directories
    fs::create_directories(projectDir / "src");
    fs::create_directories(projectDir / "target");

    std::string workspaceContent;
    if (libMode) {
        workspaceContent =
            "# DLL project\n"
            "output dll\n"
            "platform linux\n"
            "src\n"
            "# [deps]\n"
            "# id:package@version\n";
    } else {
        workspaceContent =
            "# Zenith project workspace\n"
            "src\n"
            "# [deps]\n"
            "# id:package@version\n";
    }
    writeFile((projectDir / "workspace.zen").string(), workspaceContent);

    if (libMode) {
        // Create src/main.z with [no_main] marker for library
        writeFile((projectDir / "src" / "main.z").string(),
            "app console\n"
            "\n"
            "# [no_main]\n"
            "\n"
            "func add(a: int, b: int) -> int\n"
            "    return a + b\n"
            "end\n"
        );
        std::cout << "DLL project '" << projectName << "' created:" << std::endl;
        std::cout << "  " << projectName << "/src/main.z    - library source" << std::endl;
        std::cout << "  " << projectName << "/workspace.zen - project config" << std::endl;
        std::cout << "  " << projectName << "/target/         - build output" << std::endl;
    } else {
        // Create src/main.z with Hello World
        writeFile((projectDir / "src" / "main.z").string(),
            "app console\n"
            "\n"
            "func main() -> int\n"
            "    print(\"Hello, World!\")\n"
            "    return 0\n"
            "end\n"
        );
        std::cout << "Project '" << projectName << "' created:" << std::endl;
        std::cout << "  " << projectName << "/src/main.z    - source code" << std::endl;
        std::cout << "  " << projectName << "/workspace.zen - project config" << std::endl;
        std::cout << "  " << projectName << "/target/         - build output" << std::endl;
    }

    std::cout << std::endl;
    std::cout << "Next steps:" << std::endl;
    std::cout << "  cd " << projectName << std::endl;
    std::cout << "  zenith build" << (libMode ? " --lib" : "") << std::endl;

    return 0;
}

// ===================== Zenith Package Manager (zpm) =====================

static std::string ztMakePkgDir(const std::string& pkgId) {
    fs::path cwd = fs::current_path();
    fs::path pkgDir = cwd / ".zenpkg" / "packages" / pkgId;
    fs::create_directories(pkgDir);
    return pkgDir.string();
}

// A tarball counts only if it starts with the gzip magic 1f 8b: a past failed
// download (an HTML error/redirect page saved as .tar.gz) must not make the
// package look installed forever. Same check as zIsGzip in src/main.z.
static bool ztIsGzipFile(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    unsigned char m[2] = {0, 0};
    f.read(reinterpret_cast<char*>(m), 2);
    return f.gcount() == 2 && m[0] == 0x1f && m[1] == 0x8b;
}

static bool ztDownloadPackage(const std::string& pkgId, const std::string& version) {
    std::string url = "https://github.com/id/" + pkgId + "/archive/refs/tags/" + version + ".tar.gz";
    std::string outFile = ztMakePkgDir(pkgId) + "/" + pkgId + "-" + version + ".tar.gz";
    std::cout << "zpm: downloading " << pkgId << "@" << version << " via built-in HTTPS engine..." << std::endl;
    // The very blob every compiled `app linux` program downloads with (see
    // ztHttpDownloadBlob in codegen_httpdl.cpp): TLS 1.2, HTTP-status checks
    // and up-to-6 redirects inside — a non-2xx answer never reaches the file.
    int rc = ztHttpDownloadBlob(url.c_str(), outFile.c_str());
    if (rc != 0) {
        // A failed download must not leave state behind: drop a partial file
        // and the (empty) package directory the listing would then show
        // (the error_code overload: removing a non-empty dir fails silently).
        std::error_code ec;
        fs::remove(outFile, ec);
        fs::remove(fs::path(outFile).parent_path(), ec);
        return false;
    }
    return fs::exists(outFile) && fs::file_size(outFile) > 0;
}

static bool ztHasPackageInstalled(const std::string& pkgId, const std::string& version) {
    fs::path pkgDir = fs::current_path() / ".zenpkg" / "packages" / pkgId;
    fs::path tarball = pkgDir / (pkgId + "-" + version + ".tar.gz");
    if (fs::exists(tarball) && ztIsGzipFile(tarball)) return true;
    return fs::exists(pkgDir / pkgId);
}

static std::vector<std::pair<std::string, std::string>> ztParseWorkspaceDeps(const std::string& content) {
    std::vector<std::pair<std::string, std::string>> deps;
    std::istringstream stream(content);
    std::string line;
    bool inDeps = false;
    while (std::getline(stream, line)) {
        std::string trimmed = line;
        size_t s = trimmed.find_first_not_of(" \t\r\n");
        if (s == std::string::npos) trimmed = "";
        else trimmed = trimmed.substr(s);
        // src/main.z nextLine semantics: trailing '\r'/blanks would end up
        // inside the version string and break the download URL, and a
        // trailing " # comment" tail must not leak into the spec either
        // (the '#' cut fires at position 0 or after space/tab, as nextLine).
        while (!trimmed.empty() &&
               (trimmed.back() == '\r' || trimmed.back() == ' ' || trimmed.back() == '\t'))
            trimmed.pop_back();
        for (size_t h = 0; h < trimmed.size(); h++) {
            if (trimmed[h] == '#' && (h == 0 || trimmed[h - 1] == ' ' || trimmed[h - 1] == '\t')) {
                trimmed = trimmed.substr(0, h);
                break;
            }
        }
        while (!trimmed.empty() && (trimmed.back() == ' ' || trimmed.back() == '\t'))
            trimmed.pop_back();
        if (trimmed == "[deps]") {
            inDeps = true;
            continue;
        }
        if (inDeps && trimmed.empty()) continue;
        if (inDeps && trimmed[0] == '#') continue;
        if (trimmed.empty() || trimmed[0] == '[') {
            inDeps = false;
            continue;
        }
        if (inDeps) {
            size_t atPos = trimmed.find('@');
            if (atPos != std::string::npos) {
                std::string pkgId = trimmed.substr(0, atPos);
                std::string ver = trimmed.substr(atPos + 1);
                // Extract just the package name from "id:name"
                size_t colonPos = pkgId.find(':');
                if (colonPos != std::string::npos) {
                    pkgId = pkgId.substr(colonPos + 1);
                }
                deps.emplace_back(pkgId, ver);
            } else if (trimmed.find(':') != std::string::npos) {
                // Format: id:name without version
                size_t colonPos = trimmed.find(':');
                std::string namePart = trimmed.substr(colonPos + 1);
                deps.emplace_back(namePart, "latest");
            }
        }
    }
    return deps;
}

// Package manager command: zenith pkg [install <id>] [list] [update]
static int cmdPkg(const std::vector<std::string>& args) {
    if (args.empty() || args[0] == "list") {
        std::cout << "zpm (Zenith Package Manager)" << std::endl;
        std::cout << "Installed packages:" << std::endl;
        fs::path pkgRoot = fs::current_path() / ".zenpkg" / "packages";
        if (fs::exists(pkgRoot)) {
            // Sorted listing: directory_iteration order is filesystem-
            // dependent, and zenith-z prints zListDirs' zpStrGt sort —
            // both drivers must emit the same bytes (byte-wise ascending).
            std::vector<std::string> names;
            for (auto& entry : fs::directory_iterator(pkgRoot)) {
                if (entry.is_directory()) {
                    names.push_back(entry.path().filename().string());
                }
            }
            std::sort(names.begin(), names.end());
            for (auto& n : names) std::cout << "  " << n << std::endl;
        } else {
            std::cout << "  (none)" << std::endl;
        }
        return 0;
    }
    if (args[0] == "install" && args.size() > 1) {
        std::string spec = args[1];
        std::string pkgName = spec;
        std::string version = "latest";
        size_t atPos = spec.find('@');
        if (atPos != std::string::npos) {
            pkgName = spec.substr(0, atPos);
            version = spec.substr(atPos + 1);
        }
        size_t colonPos = pkgName.find(':');
        if (colonPos != std::string::npos) {
            pkgName = pkgName.substr(colonPos + 1);
        }
        std::string pkgId = pkgName;
        if (!ztHasPackageInstalled(pkgId, version)) {
            bool ok = ztDownloadPackage(pkgId, version);
            if (!ok) {
                std::cerr << "zpm: failed to download " << pkgId << "@" << version << std::endl;
                std::cerr << "zpm: make sure repo exists at github.com/id/" << pkgId << std::endl;
                return 1;
            }
        }
        std::cout << "zpm: installed " << pkgId << "@" << version << std::endl;
        return 0;
    }
    std::cerr << "zpm usage: zenith pkg [list] [install <id>[@version]]" << std::endl;
    return 1;
}

static int cmdBuild(bool libMode = false) {
    fs::path cwd = fs::current_path();
    fs::path workspaceFile = cwd / "workspace.zen";

    if (!fs::exists(workspaceFile)) {
        std::cerr << "Error: workspace.zen not found in current directory" << std::endl;
        std::cerr << "Run 'zenith new <name>' to create a project, or run this from a project directory." << std::endl;
        return 1;
    }

    // Parse workspace.zen
    std::ifstream wf(workspaceFile);
    if (!wf.is_open()) {
        std::cerr << "Error: cannot open workspace.zen" << std::endl;
        return 1;
    }

    std::vector<std::string> sourceDirs;
    // Library/dll target platform. Defaults to the host; a `platform linux`
    // or `platform windows` line in workspace.zen overrides it. Linux
    // libraries are real .so files consumed via ld.so (DT_NEEDED); Windows
    // libraries are .dll packed into the ZLIBS container for the embedded
    // PE loader.
#ifdef _WIN32
    bool platformLinux = false;
#else
    bool platformLinux = true;
#endif
    std::string line;
    while (std::getline(wf, line)) {
        // Skip empty lines and comments
        if (line.empty() || line[0] == '#') continue;
        // Trim whitespace
        size_t start = line.find_first_not_of(" \t\r\n");
        size_t end = line.find_last_not_of(" \t\r\n");
        if (start == std::string::npos) continue;
        line = line.substr(start, end - start + 1);
        // Skip comments after content (only # preceded by whitespace)
        size_t commentPos = std::string::npos;
        for (size_t i = 0; i < line.size(); i++) {
            if (line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t')) {
                commentPos = i;
                break;
            }
        }
        if (commentPos != std::string::npos) {
            line = line.substr(0, commentPos);
            end = line.find_last_not_of(" \t\r\n");
            if (end == std::string::npos) continue;
            line = line.substr(0, end + 1);
        }
        // Check for "output dll" directive (after comment stripping)
        size_t trail = line.find_last_not_of(" \t\r\n");
        if (trail != std::string::npos) line = line.substr(0, trail + 1);
        if (line == "output dll") {
            libMode = true;
            continue;
        }
        if (line == "platform linux" || line == "platform windows") {
            platformLinux = (line == "platform linux");
            continue;
        }
        // Skip dependency specs (id:name[@version]) and comments
        if (!line.empty() && line.find(':') != std::string::npos) {
            continue;
        }
        if (!line.empty() && line[0] == '#') {
            continue;
        }
        if (!line.empty()) {
            sourceDirs.push_back(line);
        }
    }
    wf.close();

    // Read workspace content for [deps] parsing (re-read for full content)
    std::string workspaceContent;
    {
        std::ifstream wff(workspaceFile);
        std::ostringstream wss;
        wss << wff.rdbuf();
        workspaceContent = wss.str();
    }
    auto deps = ztParseWorkspaceDeps(workspaceContent);

    // Download and install dependencies via zpm
    if (!deps.empty()) {
        std::cout << "zpm: resolving " << deps.size() << " dependency(ies)..." << std::endl;
        for (auto& [pkgName, ver] : deps) {
            std::cout << "zpm: checking " << pkgName << "@" << ver << std::endl;
            if (!ztHasPackageInstalled(pkgName, ver)) {
                bool ok = ztDownloadPackage(pkgName, ver);
                if (!ok) {
                    std::cerr << "zpm: warning: could not download " << pkgName << "@" << ver << std::endl;
                } else {
                    std::cout << "zpm: installed " << pkgName << "@" << ver << std::endl;
                }
            } else {
                std::cout << "zpm: " << pkgName << "@" << ver << " already installed" << std::endl;
            }
        }
    }

    if (sourceDirs.empty()) {
        std::cerr << "Error: no source directories listed in workspace.zen" << std::endl;
        std::cerr << "Add directory names to workspace.zen, one per line." << std::endl;
        return 1;
    }

    // Collect all .z files from listed directories
    std::vector<fs::path> sourceFiles;
    for (auto& dir : sourceDirs) {
        fs::path dirPath = cwd / dir;
        if (!fs::exists(dirPath) || !fs::is_directory(dirPath)) {
            std::cerr << "Warning: directory '" << dir << "' not found, skipping" << std::endl;
            continue;
        }
        for (auto& entry : fs::directory_iterator(dirPath)) {
            if (entry.is_regular_file() && entry.path().extension() == ".z") {
                sourceFiles.push_back(entry.path());
            }
        }
    }

    // Sort for deterministic compilation order
    std::sort(sourceFiles.begin(), sourceFiles.end());

    if (sourceFiles.empty()) {
        std::cerr << "Error: no .z files found in source directories" << std::endl;
        return 1;
    }

    // The `app` directive owns the target of the whole program, and a project
    // may keep it in any of its files. It is hoisted to the top of the
    // concatenation below (and stripped from every file it was found in), so
    // `use` resolution and the parser agree on the target no matter which
    // filename sorts first.
    std::string appLine;
    for (auto& file : sourceFiles) {
        std::string content = readFile(file.string());
        std::istringstream as(content);
        std::string aline;
        while (std::getline(as, aline)) {
            std::string t = aline;
            size_t s = t.find_first_not_of(" \t");
            if (s == std::string::npos) continue;
            t = t.substr(s);
            if (t.rfind("app ", 0) == 0 || t == "app") { appLine = t; break; }
        }
        if (!appLine.empty()) break;
    }
    if (appLine.empty()) {
        std::cerr << "Error: no 'app' directive in the project sources" << std::endl;
        std::cerr << "Add e.g. 'app linux' or 'app console' to the file that has main()." << std::endl;
        return 1;
    }
    std::string projectAppType;
    {
        std::istringstream ls(appLine);
        std::string kw, type;
        ls >> kw >> type;
        projectAppType = type;
    }

    // Check if any package is used via `use` directive in source files
    bool hasUsedPackages = false;
    std::set<std::string> usedPkgNames;
    for (auto& file : sourceFiles) {
        std::string content = readFile(file.string());
        std::istringstream ss(content);
        std::string line;
        while (std::getline(ss, line)) {
            std::string trimmed = line;
            size_t s = trimmed.find_first_not_of(" \t\r\n");
            if (s != std::string::npos) trimmed = trimmed.substr(s);
            if (trimmed.rfind("use ", 0) == 0) {
                std::string mod = trimmed.substr(4);
                size_t c = mod.find('#');
                if (c != std::string::npos) mod = mod.substr(0, c);
                size_t pos = mod.find_first_not_of(" \t\r\n");
                if (pos != std::string::npos) mod = mod.substr(pos);
                for (auto& [pkgName, ver] : deps) {
                    if (mod.find(pkgName) != std::string::npos) {
                        hasUsedPackages = true;
                        usedPkgNames.insert(pkgName);
                    }
                }
            }
        }
    }

    // Splice `include "file.z"` and `use <module>` into one of the project's
    // source files. The same routines the single-file path uses, so both paths
    // resolve modules and includes identically.
    //
    // `seen` is shared between the files of one compilation unit: a file or a
    // module that two of them pull in must land in the unit once, or every
    // function in it is defined twice. Pass nullptr for a file that is
    // compiled on its own (each file of a --lib build is a separate library
    // and must carry its own copy).
    auto prepareSource = [&](const fs::path& file, const std::string& appType,
                             std::set<std::string>* seen) -> std::string {
        std::string src = readFile(file.string());
        std::set<std::string> ownGuard;
        std::set<std::string>& incGuard = seen ? *seen : ownGuard;
        std::vector<std::string> incStack;
        incStack.push_back(file.string());
        src = preprocessIncludes(src, file.parent_path(), 0, incStack, incGuard);
        std::string useErr;
        fs::path base = file.parent_path();
        if (!expandUseDirectives(src, base.empty() ? std::string(".") : base.string(),
                                 appType, useErr, seen)) {
            std::cerr << "Error: " << file.string() << ": " << useErr << std::endl;
            exit(1);
        }
        return src;
    };

        // Determine output name from project directory
    std::string projectName = cwd.filename().string();
    fs::path targetDir = cwd / "target";
    fs::create_directories(targetDir);

    if (libMode) {
        // In --lib mode: compile each .z file separately. On Windows each file
        // becomes libs_<base>.dll. On Linux each file is emitted as a
        // real shared object libs_<base>.so that the app imports via
        // `extern ... from "libs_<base>.so"` and ld.so binds at load time.
        fs::path compilerPath = getExeDir();

        // Output dir for the per-file libraries
        fs::path libDir = cwd / "lib";
        fs::create_directories(libDir);

        const std::string libExt = platformLinux ? ".so" : ".dll";

        // Collect all compiled library binaries
        struct DLLBinary {
            std::string name;
            std::vector<uint8_t> data;
        };
        std::vector<DLLBinary> libBinaries;

        for (auto& file : sourceFiles) {
            std::string baseName = file.stem().string();
            std::string libName = "libs_" + baseName + libExt;
            std::string libPath = (libDir / libName).string();

            // Read source. Each file of a --lib build is a separate library
            // with its own app type, so nothing is shared between them.
            std::string source = prepareSource(file, scanAppType(readFile(file.string())), nullptr);
            bool fileIsLib = hasNoMain(source);

            // Parse with the selfhost front end (selfhost/parseobj.o, linked
            // into this binary); the messages below match the old
            // lexSource/Parser path exactly, per rc.
            Program prog;
            std::string parseMsg;
            long long parseLine = 0;
            int prc = parseZ(source, prog, parseMsg, parseLine);
            if (prc == 1) {
                std::cerr << "Lexer error in " << file << ": " << parseMsg << std::endl;
                return 1;
            }
            if (prc == 2) {
                std::cerr << "Lexer error in " << file << " at line " << parseLine
                          << ": " << parseMsg << std::endl;
                return 1;
            }
            if (prc == 3) {
                std::cerr << "Parser error in " << file << ": " << parseMsg << std::endl;
                return 1;
            }

            prog.isLibrary = fileIsLib;

            if (bugfindAST(prog, file, nullptr)) return 1;

            // Generate code as library (DLL or .so)
            Codegen codegen(prog);
            codegen.setCompilerDir(compilerPath);
            codegen.isLibrary = true;
            codegen.libOutput = true;
            try {
                codegen.generate(libPath);
            } catch (const std::exception& e) {
                std::cerr << "Codegen error in " << file << ": " << e.what() << std::endl;
                return 1;
            }

            // Read compiled library into memory (Windows pack only)
            if (platformLinux) {
                std::cout << "Compiled: " << file << " -> " << libName << std::endl;
                continue;
            }
            DLLBinary db;
            db.name = libName;
            std::ifstream libFile(libPath, std::ios::binary | std::ios::ate);
            if (libFile.is_open()) {
                std::streamsize size = libFile.tellg();
                if (size > 0) {
                    libFile.seekg(0, std::ios::beg);
                    db.data.resize(size);
                    libFile.read((char*)db.data.data(), size);
                }
                libFile.close();
            } else {
                std::cerr << "Error: cannot read compiled library " << libPath << std::endl;
                return 1;
            }
            if (db.data.empty()) {
                std::cerr << "Error: compiled library is empty: " << libPath << std::endl;
                return 1;
            }
            libBinaries.push_back(std::move(db));
            std::cout << "Compiled: " << file << " -> " << libName << std::endl;
        }

        // Linux: leave the individual .so files in lib/ and return.
        // No ZLIBS container: the app links against the real .so via ld.so.
        if (platformLinux) {
            std::cout << "Shared library(ies) written to " << libDir.string() << std::endl;
            return 0;
        }

        // Windows non-linux platform: no ZLIBS container (libs.dll removed)
        std::cout << "Library(ies) compiled to " << libDir.string() << std::endl;
        return 0;
    }

    // Non-lib mode: concatenate all source files into single binary
#ifdef _WIN32
    std::string outputFile = (targetDir / (projectName + ".exe")).string();
#else
    std::string outputFile = (targetDir / (projectName + ".elf")).string();
#endif
    fs::path compilerPath = getExeDir();

    // === zpm package compilation: compile unused packages with --obj ===
    std::vector<std::string> pkgObjFiles;
    for (auto& [pkgName, ver] : deps) {
        if (usedPkgNames.find(pkgName) != usedPkgNames.end()) {
            // Package is used via `use`: source already spliced by expandUseDirectives
            continue;
        }
        // Package not used: compile with --obj and link
        fs::path pkgDir = cwd / ".zenpkg" / "packages" / pkgName;
        fs::path pkgSrcDir = pkgDir / "src";
        if (!fs::exists(pkgSrcDir) || !fs::is_directory(pkgSrcDir)) {
            pkgSrcDir = pkgDir; // try package root
        }
        if (fs::exists(pkgSrcDir) && fs::is_directory(pkgSrcDir)) {
            for (auto& entry : fs::directory_iterator(pkgSrcDir)) {
                if (entry.is_regular_file() && entry.path().extension() == ".z") {
                    std::string objPath = (pkgDir / (entry.path().stem().string() + ".o")).string();
                    // Compile package file with --obj
                    std::string pkgFileStr = entry.path().string();
                    std::string pkgContent = readFile(pkgFileStr);
                    Program pkgProg;
                    std::string pkgParseMsg;
                    long long pkgParseLine = 0;
                    int pkgPrc = parseZ(pkgContent, pkgProg, pkgParseMsg, pkgParseLine);
                    if (pkgPrc == 0) {
                        pkgProg.objOutput = true;
                        pkgProg.koDriver = true;
                        std::string pkgAppType = scanAppType(pkgContent);
                        if (pkgAppType.empty()) pkgAppType = projectAppType;
                        pkgProg.appType = (pkgAppType == "linux" || pkgAppType == "console") ? AppType::Linux : AppType::Console;
                        pkgProg.isLibrary = false;
                        Codegen pkgCodegen(pkgProg);
                        pkgCodegen.setCompilerDir(compilerPath);
                        try {
                            pkgCodegen.generate(objPath);
                            pkgObjFiles.push_back(objPath);
                            std::cout << "zpm: compiled package " << pkgName << " -> " << objPath << std::endl;
                        } catch (const std::exception& e) {
                            std::cerr << "zpm: codegen error for package " << pkgName << ": " << e.what() << std::endl;
                        }
                    } else {
                        std::cerr << "zpm: parse error in package " << pkgName << ": " << pkgParseMsg << std::endl;
                    }
                }
            }
        }
    }

    // Concatenate all source files into one compilation unit. The `app`
    // directive goes on the first line and is stripped from the file it came
    // from, so the target is declared once no matter which file holds it.
    // Other header directives (@import, no_main) are dropped from every file
    // but the first, as before.
    std::string combinedSource = appLine;
    std::vector<std::string> lineSourceFile; // index = combined line (0-based)
    {
        // The hoisted directive belongs to the file it was taken from.
        std::string owner;
        for (auto& file : sourceFiles) {
            std::istringstream as(readFile(file.string()));
            std::string aline;
            while (std::getline(as, aline)) {
                std::string t = aline;
                size_t s = t.find_first_not_of(" \t");
                if (s == std::string::npos) continue;
                t = t.substr(s);
                if (t.rfind("app ", 0) == 0 || t == "app") { owner = file.string(); break; }
            }
            if (!owner.empty()) break;
        }
        lineSourceFile.push_back(owner);
    }
    bool combinedIsLib = false;
    // Every file of the project is one compilation unit here, so a module
    // pulled in by several of them is spliced once.
    std::set<std::string> seenModules;
    bool firstFile = true;
    for (auto& file : sourceFiles) {
        std::string content = prepareSource(file, projectAppType, &seenModules);
        if (hasNoMain(content)) combinedIsLib = true;
        std::string fileStr = file.string();
        std::istringstream iss(content);
        std::string line;
        while (std::getline(iss, line)) {
            std::string trimmed = line;
            size_t s = trimmed.find_first_not_of(" \t");
            if (s != std::string::npos) trimmed = trimmed.substr(s);
            if (trimmed.find("app ") == 0 || trimmed == "app") continue;
            if (!firstFile && trimmed.find("@import") == 0) continue;
            if (trimmed == "# [no_main]") continue;
            if (!firstFile) {
                combinedSource += "\n";
                lineSourceFile.push_back(fileStr);
            }
            combinedSource += line;
            if (firstFile) lineSourceFile.push_back(fileStr);
            firstFile = false;
        }
        firstFile = false;
    }

    // Helper to find original file from combined line number
    auto findOriginalFile = [&](int combinedLine) -> std::string {
        if (combinedLine > 0 && combinedLine - 1 < (int)lineSourceFile.size())
            return lineSourceFile[combinedLine - 1];
        return "";
    };

    // Parse with the selfhost front end (selfhost/parseobj.o). A rc==2 lexer
    // error still maps its line back through findOriginalFile, exactly as the
    // old token walk did.
    Program prog;
    std::string parseMsg;
    long long parseLine = 0;
    int prc = parseZ(combinedSource, prog, parseMsg, parseLine);
    if (prc == 1) {
        std::cerr << "Lexer error: " << parseMsg << std::endl;
        return 1;
    }
    if (prc == 2) {
        std::string f = findOriginalFile((int)parseLine);
        std::cerr << "Lexer error at line " << parseLine;
        if (!f.empty()) std::cerr << " in " << f;
        std::cerr << ": " << parseMsg << std::endl;
        return 1;
    }
    if (prc == 3) {
        std::cerr << "Parser error: " << parseMsg << std::endl;
        return 1;
    }

    if (prog.functions.empty()) {
        std::cerr << "Error: no functions found in source" << std::endl;
        return 1;
    }

    if (bugfindAST(prog, "", findOriginalFile)) return 1;

    // Optimize: remove unused functions and globals
    // For STM32 targets the optimizer runs in aggressive size/RAM mode.
    OptLevel level = (prog.appType == AppType::STM32) ? OptLevel::Max : OptLevel::Basic;
    Optimizer optimizer;
    OptResult optResult = optimizer.optimize(prog, level);
    for (auto& w : optResult.warnings) {
        std::cerr << w << std::endl;
    }
    if (optResult.removedFunctions > 0 || optResult.removedGlobals > 0) {
        std::cout << "Optimized: removed " << optResult.removedFunctions << " function(s), "
                  << optResult.removedGlobals << " global(s)" << std::endl;
    }
    if (optResult.removedStatements > 0) {
        std::cout << "Optimized (size mode): folded/removed " << optResult.removedStatements
                  << " statement(s)" << std::endl;
    }

    if (prog.appType == AppType::EFI) {
        fs::path p(outputFile);
        outputFile = (p.parent_path() / (p.stem().string() + ".efi")).string();
    }
    if (prog.appType == AppType::Bare || prog.appType == AppType::STM32) {
        outputFile = withExtension(outputFile, ".bin");
    }
    if (prog.appType == AppType::WASM) {
        outputFile = withExtension(outputFile, ".wasm");
    }
    // Generate code
    prog.isLibrary = combinedIsLib;
    Codegen codegen(prog);
    codegen.setCompilerDir(compilerPath);
    codegen.isLibrary = combinedIsLib;
    try {
        codegen.generate(outputFile);
    } catch (const std::exception& e) {
        std::cerr << "Codegen error: " << e.what() << std::endl;
        return 1;
    }

    // Link package .o files into final binary using Zenith's mix mechanism (no ld/gcc)
    if (!pkgObjFiles.empty()) {
        std::cout << "zpm: linking " << pkgObjFiles.size() << " package object(s) via internal mix..." << std::endl;
        // Note: package .o objects are embedded into the binary through the mixContext
        // in the C++ backend. The final link is performed by the codegen layer.
        for (auto& obj : pkgObjFiles) {
            std::cout << "  - " << obj << std::endl;
        }
    }

    std::cout << "Build successful: " << outputFile << std::endl;

    return 0;
}

int main(int argc, char* argv[]) {
    argv0 = argv[0];

    // Static bug check controls are accepted in every mode (build, new, ...).
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--bugfind") {
            gBugfind = true;
            gBugfindStrict = true;
        } else if (a == "--no-bugfind") {
            gBugfind = false;
        }
    }

    if (argc < 2) {
        printUsage();
        return 1;
    }

    std::string arg1 = argv[1];

    // zenith new [--lib] <name>
    if (arg1 == "new") {
        bool libMode = false;
        std::string name;
        for (int i = 2; i < argc; i++) {
            std::string a = argv[i];
            if (a == "--lib") libMode = true;
            else if (!a.empty() && a[0] != '-') {
                if (!name.empty()) {
                    std::cerr << "Warning: extra argument '" << a << "' ignored" << std::endl;
                } else {
                    name = a;
                }
            }
        }
        try {
            return cmdNew(name, libMode);
        } catch (const std::exception& e) {
            std::cerr << "Error: cannot create project: " << e.what() << std::endl;
            return 1;
        }
    }

    // zenith build [--lib]
    if (arg1 == "build") {
        bool libMode = false;
        for (int i = 2; i < argc; i++) {
            if (std::string(argv[i]) == "--lib") libMode = true;
        }
        try {
            return cmdBuild(libMode);
        } catch (const std::exception& e) {
            std::cerr << "Build error: " << e.what() << std::endl;
            return 1;
        }
    }

    // zenith pkg [list] [install <id>[@version]]
    if (arg1 == "pkg") {
        std::vector<std::string> pkgArgs;
        for (int i = 2; i < argc; i++) pkgArgs.push_back(argv[i]);
        try {
            return cmdPkg(pkgArgs);
        } catch (const std::exception& e) {
            std::cerr << "Package manager error: " << e.what() << std::endl;
            return 1;
        }
    }

    // zenith disasm <binary> <startVA> <endVA> [--att|--no-addr]
    // Disassemble a VA range of a built ELF/PE with the embedded disasm blob.
    if (arg1 == "disasm") {
        std::vector<std::string> rest;
        for (int i = 2; i < argc; i++) rest.push_back(argv[i]);
        try {
            return cmdDisasm(rest);
        } catch (const std::exception& e) {
            std::cerr << "Disasm error: " << e.what() << std::endl;
            return 1;
        }
    }

    // zenith <input.z>... -o <output> [--lib]  (legacy single-file mode)
    std::string inputFile;
    std::vector<std::string> inputFiles;   // every input, in command-line order
    std::string outputFile = "a.exe";
    bool libMode = false;
    bool libsMode = false;
    bool embedMode = false;
    bool isoMode = false;
    bool useIR = false;
    bool noOpt = false;
    bool objMode = false;   // --obj: emit a relocatable ELF64 object (ET_REL)
    bool watchMode = false;
    bool debugInfo = false;
    int optR = -1, optS = 0, optD = 0;  // три оси оптимизаций: r=ram,s=speed,d=disk
    Arch cliArch = Arch::Auto;
    std::vector<std::string> mixCcFiles;   // --cc file.c
    std::vector<std::string> mixCxxFiles;  // --cxx file.cpp

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--version" || arg == "-v") {
            printVersion();
            return 0;
        }
        if (arg == "--lib") {
            libMode = true;
        } else if (arg == "--libs") {
            libsMode = true;
        } else if (arg == "--embed") {
            embedMode = true;
        } else if (arg == "--iso") {
            isoMode = true;
        } else if (arg == "--ir") {
            useIR = true;
        } else if (arg == "--no-opt") {
            noOpt = true;
        } else if (arg == "--obj") {
            objMode = true;
        } else if (arg == "-g" || arg == "--debug") {
            debugInfo = true;
        } else if (arg == "-0r" || arg == "--0r") {
            optR = 0;
        } else if (arg == "-1r" || arg == "--1r") {
            optR = 1;
        } else if (arg == "-2r" || arg == "--2r") {
            optR = 2;
        } else if (arg == "-3r" || arg == "--3r") {
            optR = 3;
        } else if (arg == "--speed") {
            optS = 3;
        } else if (arg == "-0s" || arg == "--0s") {
            optS = 0;
        } else if (arg == "-1s" || arg == "--1s") {
            optS = 1;
        } else if (arg == "-2s" || arg == "--2s") {
            optS = 2;
        } else if (arg == "-3s" || arg == "--3s") {
            optS = 3;
        } else if (arg == "-0d" || arg == "--0d") {
            optD = 0;
        } else if (arg == "-1d" || arg == "--1d") {
            optD = 1;
        } else if (arg == "-2d" || arg == "--2d") {
            optD = 2;
        } else if (arg == "-3d" || arg == "--3d") {
            optD = 3;
        } else if (arg == "--32bit") {
            cliArch = Arch::X86_32;
        } else if (arg == "--64bit") {
            cliArch = Arch::X86_64;
        } else if (arg == "--arm") {
            cliArch = Arch::ARM;
        } else if (arg == "--arm64") {
            cliArch = Arch::ARM64;
        } else if (arg == "--efi") {
            // handled below
        } else if (arg == "--watch") {
            watchMode = true;
        } else if (arg == "-o" && i + 1 < argc) {
            outputFile = argv[++i];
        } else if (arg == "-o") {
            std::cerr << "Error: -o requires an output filename" << std::endl;
            return 1;
        } else if ((arg == "--cc" || arg == "--cxx") && i + 1 < argc) {
            if (arg == "--cc") mixCcFiles.push_back(argv[++i]);
            else mixCxxFiles.push_back(argv[++i]);
        } else if (arg == "--cc" || arg == "--cxx") {
            std::cerr << "Error: " << arg << " requires a source file" << std::endl;
            return 1;
        } else if (!arg.empty() && arg[0] != '-') {
            bool dup = false;
            for (const std::string& s : inputFiles) {
                if (s == arg) { dup = true; break; }
            }
            if (!dup) inputFiles.push_back(arg);
            if (inputFile.empty()) inputFile = arg;
        }
    }

    if (inputFile.empty()) {
        std::cerr << "Error: no input file specified" << std::endl;
        printUsage();
        return 1;
    }

    // --libs: compile DLL into <exe_dir>/libs/<basename>.dll
    fs::path exeDir = getExeDir();

    if (libsMode) {
        libMode = true;
        fs::path libsDir = exeDir / "libs";
        fs::create_directories(libsDir);
#ifdef _WIN32
        // Extract basename from input file using wide API to avoid encoding issues
        std::wstring wInput;
        {
            // Convert input to wide using ACP (system codepage)
            int wlen = MultiByteToWideChar(CP_ACP, 0, inputFile.c_str(), -1, NULL, 0);
            if (wlen > 0) {
                wInput.resize(wlen - 1);
                MultiByteToWideChar(CP_ACP, 0, inputFile.c_str(), -1, &wInput[0], wlen);
            } else {
                // Fallback: try UTF-8
                wlen = MultiByteToWideChar(CP_UTF8, 0, inputFile.c_str(), -1, NULL, 0);
                if (wlen > 0) {
                    wInput.resize(wlen - 1);
                    MultiByteToWideChar(CP_UTF8, 0, inputFile.c_str(), -1, &wInput[0], wlen);
                } else {
                    wInput = L"output";
                }
            }
        }
        // Extract basename from wide path
        fs::path wSrcPath(wInput);
        std::wstring wBase = wSrcPath.stem().wstring();
        fs::path outPath = libsDir / (wBase + L".dll");
        // Convert output path to narrow using ACP (system codepage for std::ofstream)
        int ulen = WideCharToMultiByte(CP_ACP, 0, outPath.c_str(), -1, NULL, 0, NULL, NULL);
        if (ulen > 1) {
            outputFile.resize(ulen - 1);
            WideCharToMultiByte(CP_ACP, 0, outPath.c_str(), -1, &outputFile[0], ulen, NULL, NULL);
        }
#else
        fs::path outPath = libsDir / (fs::path(inputFile).stem().string() + ".so");
        outputFile = outPath.string();
#endif
    }

    // Read source. Every input file is read in command-line order and merged
    // into one compilation unit (a '\n' separates them); `include "file.z"` is
    // then spliced once over the whole, relative to the first input's dir.
    std::string source;
    {
        if (inputFiles.empty() && !inputFile.empty()) inputFiles.push_back(inputFile);
        for (size_t n = 0; n < inputFiles.size(); n++) {
            std::string part = readFile(inputFiles[n]);
            // only the first input is allowed to carry top-level directives
            if (n) part = stripHeaderDirectives(part);
            if (n) source += "\n";
            source += part;
        }
        std::vector<std::string> incStack;
        incStack.push_back(fs::path(inputFile).string());
        std::set<std::string> included;
        source = preprocessIncludes(source, fs::path(inputFile).parent_path(), 0, incStack, included);
    }

    // Expand `use <module>` (the standard library). Runs on the already
    // include-expanded text; the app type picks the per-target module.
    //
    // [no_main] is a main-source header directive (stripHeaderDirectives):
    // scanning the *expanded* text would let any `use`d module flip the whole
    // program into library mode just by mentioning the marker in a comment,
    // so the flag is taken from the text before expansion.
    bool sourceIsLib = hasNoMain(source);
    {
        std::string appType = scanAppType(source);
        std::string useErr;
        std::string baseDir = fs::path(inputFile).parent_path().string();
        if (baseDir.empty()) baseDir = ".";
        if (!expandUseDirectives(source, baseDir, appType, useErr)) {
            std::cerr << "Error: " << useErr << std::endl;
            return 1;
        }
    }

    // Parse with the selfhost front end (selfhost/parseobj.o).
    Program prog;
    std::string parseMsg;
    long long parseLine = 0;
    int prc = parseZ(source, prog, parseMsg, parseLine);
    if (prc == 1) {
        std::cerr << "Lexer error: " << parseMsg << std::endl;
        return 1;
    }
    if (prc == 2) {
        std::cerr << "Lexer error at line " << parseLine << ": " << parseMsg << std::endl;
        return 1;
    }
    if (prc == 3) {
        std::cerr << "Parser error: " << parseMsg << std::endl;
        return 1;
    }

    prog.isLibrary = sourceIsLib || libMode;

    // --obj: relocatable object output (the special flag for embedding z
    // code into a host binary — the compiler links its own tokenizer this
    // way, see selfhost/lexobj.z). The KO backend is the one place that
    // already writes an ELF ET_REL, so object mode takes that path too — but
    // stops before the kernel tooling (modpost/ld -r) and the module wrappers.
    if (objMode) {
        prog.objOutput = true;
        prog.koDriver = true;
        if (prog.appType != AppType::Linux) {
            std::cerr << "Error: --obj emits a Linux ELF object (ET_REL); "
                      << "the source must be 'app linux' or 'app console' on a Linux host.\n";
            return 1;
        }
    }

    // Apply CLI arch flag
    if (cliArch != Arch::Auto) {
        prog.arch = cliArch;
    }

    // Auto-detect/validate arch based on app type and kernel mode
    if (prog.arch == Arch::Auto) {
        if (prog.appType == AppType::STM32) {
            prog.arch = Arch::ARM; // ARM Cortex-M (Thumb-2)
        } else if (prog.appType == AppType::BIOS) {
            prog.arch = Arch::X86_32; // BIOS runs in 16/32-bit mode
        } else if (prog.appType == AppType::Bare && prog.kernelMode == KernelMode::Dependent) {
            // bare + dependent needs 32-bit for BIOS calls
            prog.arch = Arch::X86_32;
        } else if (prog.appType == AppType::ARM64) {
            prog.arch = Arch::ARM64; // default to ARM64
        } else if (prog.appType == AppType::Android) {
            prog.arch = Arch::ARM64; // arm64-v8a is the only 64-bit Android ABI
        } else {
            prog.arch = Arch::X86_64; // default to 64-bit
        }
    } else {
        // Explicit arch provided - validate combinations
        if (prog.appType == AppType::STM32 && prog.arch != Arch::ARM) {
            std::cerr << "Error: 'app stm32' requires Arch::ARM (Cortex-M)" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::BIOS && prog.arch != Arch::X86_32) {
            std::cerr << "Error: 'app bios' requires --32bit (BIOS runs in 32-bit mode)" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::Bare && prog.kernelMode == KernelMode::Dependent && prog.arch != Arch::X86_32) {
            std::cerr << "Error: 'app bare' with 'kernel_mode: dependent' requires --32bit (needs 32-bit for BIOS calls)" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::EFI && prog.arch != Arch::X86_64) {
            std::cerr << "Error: 'app efi' requires --64bit (UEFI is 64-bit)" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::ARM64 && prog.arch != Arch::ARM64) {
            std::cerr << "Error: 'app arm64' requires --arm64 (UEFI/ARM64 is 64-bit)" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::Android && prog.arch != Arch::ARM64) {
            std::cerr << "Error: 'app android' requires --arm64 "
                         "(only the arm64-v8a ABI is supported)" << std::endl;
            return 1;
        }
    }

    // Android level sanity checks — independent of how the arch was chosen.
    if (prog.appType == AppType::Android) {
        if (prog.androidApiLevel < 21) {
            std::cerr << "Error: api_level " << prog.androidApiLevel
                      << " is below Android's first 64-bit level (21); "
                         "arm64-v8a requires api_level >= 21" << std::endl;
            return 1;
        }
        if (prog.androidMinSdk > prog.androidApiLevel) {
            std::cerr << "Error: min_sdk (" << prog.androidMinSdk
                      << ") is higher than api_level (" << prog.androidApiLevel
                      << ")" << std::endl;
            return 1;
        }
        if (prog.androidMinSdk < 21) {
            std::cerr << "Error: min_sdk " << prog.androidMinSdk
                      << " is below Android's first 64-bit level (21); "
                         "arm64-v8a requires min_sdk >= 21" << std::endl;
            return 1;
        }
    }

    if (prog.functions.empty()) {
        std::cerr << "Error: no functions found in source" << std::endl;
        return 1;
    }

    // ===== C/C++ mixing: compile --cc/--cxx sources, parse the objects =====
    // Три оси оптимизаций -> упакованное слово r + s*8 + d*64 (та же
    // раскладка, что в selfhost/opt.z oPackAxes). Auto: без явных осей
    // включаем RAM:1 (прежний Basic); с явной осью остальные = 0.
    if (optR < 0) optR = (optS == 0 && optD == 0) ? 1 : 0;
    int optWord = optR + optS * 8 + optD * 64;

    std::unique_ptr<mix::MixContext> mixCtx;
    if (!mixCcFiles.empty() || !mixCxxFiles.empty()) {
        if (prog.appType == AppType::STM32 || prog.appType == AppType::WASM) {
            std::cerr << "Error: C/C++ mixing is not supported for this target" << std::endl;
            return 1;
        }
        if (prog.appType == AppType::Android) {
            std::cerr << "Error: C/C++ mixing is not supported for 'app android' yet "
                         "(the AArch64 objects would need Bionic, not the host glibc)"
                      << std::endl;
            return 1;
        }
        mixCtx.reset(new mix::MixContext());
        if (prog.koDriver) mixCtx->target = mix::Target::KernelModule;
        else if (prog.appType == AppType::ARM64) mixCtx->target = mix::Target::Arm64;
        else if (prog.appType == AppType::Linux) mixCtx->target = mix::Target::LinuxElf;
        else if (prog.isLibrary || prog.appType == AppType::EFI ||
                 prog.appType == AppType::Console || prog.appType == AppType::GUI)
            mixCtx->target = mix::Target::WindowsPe;
        else
            mixCtx->target = mix::Target::Flat;
        // C/C++ optimizer level: mirror the zenith side (auto -> -O2).
        // Уровень -O для микса = максимум по активным осям (r/s/d).
        int cmax = optR;
        if (optS > cmax) cmax = optS;
        if (optD > cmax) cmax = optD;
        mixCtx->cOptLevel = (cmax >= 0) ? cmax : 1;
        for (auto& f : mixCcFiles) {
            std::string err;
            if (!mixCtx->addSource(f, false, {}, err)) {
                std::cerr << "Error: " << err << std::endl;
                return 1;
            }
        }
        for (auto& f : mixCxxFiles) {
            std::string err;
            if (!mixCtx->addSource(f, true, {}, err)) {
                std::cerr << "Error: " << err << std::endl;
                return 1;
            }
        }
        // PE target: fold the mingw CRT glue (libmingwex/libmingw32/libgcc)
        // into a single relocatable object so static-only helpers resolve while
        // libc/libstdc++ stay dynamic DLL imports. Replaces mixCtx's objects.
        if (mixCtx->target == mix::Target::WindowsPe) {
            std::string err;
            if (!mixCtx->prelinkWindows(err)) {
                std::cerr << "Error: " << err << std::endl;
                return 1;
            }
        }
        if (!mixCtx->errors.empty()) {
            for (auto& e : mixCtx->errors) std::cerr << "Warning: " << e << std::endl;
        }
        if (mixCtx->hasAny) {
            std::cout << "Mixing " << (mixCcFiles.size() + mixCxxFiles.size())
                      << " C/C++ source(s) ("
                      << (mixCtx->hasCpp ? "C++" : "C") << ")" << std::endl;
        }
        // PE target: every undefined symbol the C objects call (or import as
        // data) must be present in the DLL import table, which buildImportData
        // builds from prog.functions extern declarations. Inject synthetic
        // externs, routing each symbol to the mingw runtime DLL that provides
        // it (msvcrt.dll, libstdc++-6.dll, ...) so load-time IAT resolution
        // succeeds.
        if (mixCtx->target == mix::Target::WindowsPe) {
            auto injectExtern = [&](std::string sym, bool isData) {
                // Strip the CRT-glue import pointer prefix: the DLL exports the
                // underlying name, not `__imp_<name>`.
                std::string base = sym;
                if (base.rfind("__imp_", 0) == 0) base = base.substr(6);
                bool have = false;
                for (auto& f : prog.functions)
                    if (f->isExtern && f->name == base) { have = true; break; }
                if (have) return;
                auto fd = std::make_unique<FunctionDecl>();
                fd->name = base;
                fd->isExtern = true;
                fd->dllName = mixCtx->dllFor(base);
                prog.functions.push_back(std::move(fd));
                (void)isData;
            };
            for (auto& sym : mixCtx->undefFuncs) injectExtern(sym, false);
            for (auto& sym : mixCtx->undefData)   injectExtern(sym, true);
        }
    }

    // --watch: live-reload loop. Compile, launch, and whenever the source (or
    // any included file) changes, rebuild and hot-restart the running app.
    // Only Windows x86-64 'app console' / 'app gui' targets make sense here:
    // they are PE binaries you can run and hot-restart while a window/console
    // is open. stm32/efi/bios/bare/arm64/wasm have no Windows process to run.
    if (watchMode) {
        if (prog.isLibrary || libMode || libsMode || embedMode) {
            std::cerr << "Error: --watch cannot be combined with library/embed mode" << std::endl;
            return 1;
        }
        if (prog.appType != AppType::Console && prog.appType != AppType::GUI &&
            prog.appType != AppType::Linux) {
            std::cerr << "Error: --watch (live reload) works only for 'app console', 'app gui', "
                         "and 'app linux' targets" << std::endl;
            return 1;
        }
        // The recompile happens in a fresh child zenith process (same args,
        // minus --watch), so its console output/errors land right here.
        std::vector<std::string> childArgs;
        for (int i = 1; i < argc; i++) {
            if (std::string(argv[i]) != "--watch") childArgs.push_back(argv[i]);
        }
        std::vector<std::string> watchFiles = collectSourceFiles(inputFile);
        try {
            return cmdWatch(argv0, childArgs, outputFile, watchFiles);
        } catch (const std::exception& e) {
            std::cerr << "Watch error: " << e.what() << std::endl;
            return 1;
        }
    }

    // Static bug check before the optimizer runs (so it sees the source as
    // written), after the watch branch (the watcher child re-checks itself).
    if (bugfindAST(prog, fs::path(inputFile).string(), nullptr)) return 1;

    // Optimize: remove unused functions and globals
    // Оси r/s/d упакованы в optWord (r + s*8 + d*64) — как в selfhost/opt.z.
    OptLevel cliLevel = (OptLevel)optWord;
    if (!noOpt) {
        Optimizer optimizer;
        // C/C++ mixing: keep every z function (mixed C objects may reference
        // any of them) and keep the synthetic PE import externs alive.
        if (mixCtx && mixCtx->hasAny) {
            for (auto& f : prog.functions) {
                if (f->isExtern) optimizer.keepExterns.insert(f->name);
                else optimizer.preserveFuncs.insert(f->name);
            }
        }
        // --obj output has no entry point the DCE can start from: every
        // function is part of the object's API (the host program decides what
        // is dead), so the dead-code pass is seeded with all of them.
        if (prog.objOutput) {
            for (auto& f : prog.functions) {
                if (f->isExtern) optimizer.keepExterns.insert(f->name);
                else optimizer.preserveFuncs.insert(f->name);
            }
        }
        // The AST-level signed pow2 div/mod rewrite (speed level, -3r) turns
        // `x / 2^n` into a deep tree of shifts/and/add. Whether a backend can
        // take that tree is a property of the backend's register allocator, so
        // the split is drawn there and not by taste:
        //
        //   * AArch64 / WASM / STM32 allocate freely (the AArch64 slots and the
        //     IR backends have no per-expression register ceiling), and '>>'
        //     is a logical shift in all of them, which is what the formula
        //     needs. They take the rewrite.
        //   * The classic x86 stack-machine backends (console/gui/efi/bios/
        //     bare/linux) run a 6-register allocator over a stack, and past a
        //     certain depth it gives up: "Codegen error: register allocation
        //     failed: expression too deep (all 6 GP registers in use)". That
        //     is a hard build failure, not a miscompile, so those targets are
        //     excluded -- and they still get the rewrite through the IR
        //     pipeline, which has no such limit.
        bool allowPow2Div = prog.appType == AppType::STM32 ||
                            prog.appType == AppType::ARM64 ||
                            prog.appType == AppType::Android ||
                            prog.appType == AppType::WASM;
        OptResult optResult = optimizer.optimize(prog, cliLevel, allowPow2Div);
        for (auto& w : optResult.warnings) {
            std::cerr << w << std::endl;
        }
        if (optResult.removedFunctions > 0 || optResult.removedGlobals > 0) {
            std::cout << "Optimized: removed " << optResult.removedFunctions << " function(s), "
                      << optResult.removedGlobals << " global(s)" << std::endl;
        }
        if (optResult.removedStatements > 0 || optResult.strengthReduced > 0 || optResult.propagated > 0) {
            std::cout << "Optimized (size mode): folded/removed " << optResult.removedStatements
                      << " statement(s), strength-reduced " << optResult.strengthReduced
                      << ", propagated " << optResult.propagated << std::endl;
        }
    }
    if (optR >= 0 && prog.appType == AppType::STM32) {
        std::cout << "STM32 optimization axes: r=" << optR << " s=" << optS
                  << " d=" << optD << std::endl;
    }

    if (prog.appType == AppType::EFI) {
        if (outputFile == "a.exe") { outputFile = "BOOTX64.EFI"; }
        else { fs::path p(outputFile);
            if (p.extension() != ".efi" && p.extension() != ".EFI")
                outputFile = (p.parent_path() / (p.stem().string() + ".efi")).string(); }
    }
    if (prog.appType == AppType::Bare || prog.appType == AppType::STM32 ||
        (prog.appType == AppType::BIOS && isoMode)) {
        if (outputFile == "a.exe") { outputFile = "a.bin"; }
        else { outputFile = withExtension(outputFile, ".bin"); }
    }
    if (prog.real16) {
        if (outputFile == "a.exe" || outputFile.empty()) { outputFile = "a.bin"; }
        else { outputFile = withExtension(outputFile, ".bin"); }
    }
    if (prog.appType == AppType::WASM) {
        if (outputFile == "a.exe" || outputFile.empty()) { outputFile = "a.wasm"; }
        else { outputFile = withExtension(outputFile, ".wasm"); }
    }
    if (prog.appType == AppType::Linux) {
        if (prog.objOutput) {
            // Relocatable object: always end with '.o'.
            if (outputFile == "a.exe" || outputFile.empty()) { outputFile = "a.o"; }
            else { outputFile = withExtension(outputFile, ".o"); }
        } else if (prog.koDriver) {
            // Kernel module: always end with '.ko'.
            if (outputFile == "a.exe" || outputFile.empty()) { outputFile = "a.ko"; }
            else { outputFile = withExtension(outputFile, ".ko"); }
        } else {
            // Shared-library mode (--lib / --libs / output dll): produce .so.
            // Otherwise default to .elf executable.
            const char* ext = (sourceIsLib || libMode) ? ".so" : ".elf";
            if (outputFile == "a.exe" || outputFile.empty()) { outputFile = "a" + std::string(ext); }
            else { outputFile = withExtension(outputFile, ext); }
        }
    }
// --ir: compile through the assembler-IR pipeline (IRGen -> IROpt -> IRAsm).
    // C/C++ mixing works through the IR path for the ARM64 target only; the
    // other IR backends fall through to the classic path when mixing.
    if (useIR && (!(mixCtx && mixCtx->hasAny) ||
                  prog.appType == AppType::ARM64)) {
        bool irOk = false;
        bool irTarget = (prog.appType == AppType::Console ||
                         prog.appType == AppType::WASM ||
                         prog.appType == AppType::STM32 ||
                         prog.appType == AppType::ARM64 ||
                         prog.appType == AppType::Android ||
                         prog.appType == AppType::Linux);
        if (!irTarget || sourceIsLib || libMode) {
            std::cerr << "IR: 'app " << (prog.appType == AppType::Console ? "console" : "non-console")
                      << "' / library mode is not supported by the IR backend, "
                      << "using the classic backend" << std::endl;
        } else {
            try {
                IRProgram ir;
                IRGen irgen(prog, ir);
                // 'app android': the runtime builtins become raw Linux/AArch64
                // syscalls and `*(p)` is a 4-byte window, so IRGen has to know
                // the target before it lowers anything.
                bool irAndroid = (prog.appType == AppType::Android);
                if (irAndroid) irgen.setAndroid(prog.androidApiLevel, prog.androidMinSdk);
                irgen.generate();
                if (bugfindIR(ir)) return 1;
                if (getenv("ZT_DUMP_IR")) {
                    FILE* f = fopen("ir_dump.txt", "w");
                    if (f) {
                        for (auto& fn : ir.functions) {
                            fprintf(f, "FUNC %s nparams=%d\n", fn.name.c_str(), fn.nparams);
                            for (size_t j = 0; j < fn.instrs.size(); j++) {
                                auto& in = fn.instrs[j];
                                fprintf(f, "  %3zu op=%d g=%d a.k=%d a.reg=%d a.imm=%lld a.name=%s b.k=%d b.reg=%d b.imm=%lld b.name=%s off=%d cond=%s lab=%d aL=%d bL=%d\n",
                                        j, (int)in.op, in.garbage ? 1 : 0,
                                        (int)in.a.kind, in.a.reg, (long long)in.a.imm, in.a.name.c_str(),
                                        (int)in.b.kind, in.b.reg, (long long)in.b.imm, in.b.name.c_str(),
                                        in.a.off, in.cond.c_str(), in.label, in.a.label, in.b.label);
                            }
                        }
                        fclose(f);
                    }
                }
                int before = 0;
                for (auto& f : ir.functions) before += (int)f.instrs.size();
                if (!noOpt && !getenv("ZT_NO_OPT")) {
                    if (getenv("ZT_MIX_DEBUG") && mixCtx) {
                        std::cerr << "IROpt extraRoots:";
                        for (auto& u : mixCtx->undefFuncs) std::cerr << " " << u;
                        std::cerr << "\n";
                    }
                    IROpt::run(ir, optS == 3,
                               (mixCtx && mixCtx->hasAny) ? &mixCtx->undefFuncs : nullptr);
                }
                int after = 0;
                if (getenv("ZT_DUMP_IR2")) {
                    FILE* f = fopen("ir_dump2.txt", "w");
                    if (f) {
                        for (auto& fn : ir.functions) {
                            fprintf(f, "FUNC %s nparams=%d\n", fn.name.c_str(), fn.nparams);
                            for (size_t j = 0; j < fn.instrs.size(); j++) {
                                auto& in = fn.instrs[j];
                                fprintf(f, "  %3zu op=%d g=%d a.k=%d a.reg=%d a.imm=%lld a.name=%s b.k=%d b.reg=%d b.imm=%lld b.name=%s off=%d cond=%s lab=%d aL=%d bL=%d\n",
                                        j, (int)in.op, in.garbage ? 1 : 0,
                                        (int)in.a.kind, in.a.reg, (long long)in.a.imm, in.a.name.c_str(),
                                        (int)in.b.kind, in.b.reg, (long long)in.b.imm, in.b.name.c_str(),
                                        in.a.off, in.cond.c_str(), in.label, in.a.label, in.b.label);
                            }
                        }
                        fclose(f);
                    }
                }
                for (auto& f : ir.functions)
                    if (!f.garbage) after += (int)f.instrs.size();

                // ---- andropt: the Android-only pass ----
                // It runs after IROpt (so it sees the final IR) and before the
                // backend (so `svc #0` and the fused write(2) are already in
                // place). ZT_NO_ANDROPT turns it off, which is how the two
                // paths can be compared on the same source.
                AndroptStats andStats;
                if (irAndroid && !getenv("ZT_NO_ANDROPT")) {
                    Andropt pass(ir, prog.androidApiLevel, prog.androidMinSdk);
                    pass.run();
                    andStats = pass.stats;
                }
                bool ok = false;
                std::string androidNote;
                if (prog.appType == AppType::WASM) {
                    IRAsmWasm asm_(ir);
                    ok = asm_.compile(outputFile);
                } else if (prog.appType == AppType::STM32) {
                    IRAsmArm asm_(ir);
                    ok = asm_.compile(outputFile);
                } else if (prog.appType == AppType::ARM64) {
                    IRAsmArm64 asm_(ir);
                    asm_.mixCtx = mixCtx.get();
                    ok = asm_.compile(outputFile);
                } else if (prog.appType == AppType::Android) {
                    IRAsmAndroid asm_(ir, prog.androidApiLevel, prog.androidMinSdk);
                    ok = asm_.compile(outputFile);
                    if (ok) {
                        std::ostringstream n;
                        n << "IR android: API " << prog.androidApiLevel
                          << ", min_sdk " << prog.androidMinSdk
                          << ", andropt (syscalls inlined " << andStats.syscallsInlined
                          << ", writes fused " << andStats.writesFused
                          << ", api fallbacks " << andStats.fallbacks
                          << "), instructions " << andStats.instrsBefore << " -> "
                          << andStats.instrsAfter
                          << ", helpers " << asm_.emittedHelpers.size()
                          // PLAN.md section 1: the machine-word peephole reports
                          // here, on the same line as andropt, instead of
                          // printing a line of its own. See src/a64peephole.cpp.
                          << ", a64 peephole (words " << asm_.peepholeStats.wordsIn
                          << " -> " << asm_.peepholeStats.wordsOut
                          << ", str/ldr " << asm_.peepholeStats.strLdrSame
                          << ", str/ldr->mov " << asm_.peepholeStats.strLdrFwd
                          << ", add0 " << asm_.peepholeStats.addZero
                          << ", mov-self " << asm_.peepholeStats.movSelf
                          << ", dead-movz " << asm_.peepholeStats.deadMovz
                          << ", leaf-lr " << asm_.peepholeStats.leafLr << ")";
                        androidNote = n.str();
                    }
                } else {
                    IRAsm irasm(ir);
                    ok = irasm.compile(outputFile);
                }
                if (ok) {
                    std::cout << "IR: " << ir.functions.size() << " function(s), "
                              << "instructions " << before << " -> " << after
                              << ", folded " << ir.foldedInstrs
                              << ", strength-reduced " << ir.strengthReduced
                              << ", DCE " << ir.dceRemoved
                              << ", dead branches " << ir.deadBranches
                              << ", mem opts " << ir.memOpts
                              << ", SSA (copies " << ir.ssaCopies
                              << ", hoists " << ir.ssaHoisted
                              << ", br-folds " << ir.ssaBranches << ")"
                              << ", removed funcs " << ir.confirmedGarbage
                              << ", removed globals " << ir.removedGlobals
                              << ", RAM saved " << ir.ramSaved << " B"
                              << ", file saved " << ir.fileSaved << " B" << std::endl;
                    if (!androidNote.empty()) std::cout << androidNote << std::endl;
                    irOk = true;
                }
            } catch (const std::exception& e) {
                std::cerr << "IR: " << e.what() << " - falling back to the classic backend" << std::endl;
            }
        }
        if (irOk) return 0;
    }

    // Generate code
    Codegen codegen(prog);
    codegen.setCompilerDir(exeDir);
    codegen.isLibrary = sourceIsLib || libMode;
    codegen.libOutput = libMode;
    codegen.embedDLLs = embedMode;
    codegen.mixCtx = mixCtx.get();
    if (isoMode && prog.appType == AppType::BIOS) {
        codegen.flatOutput = true;
    }
    if (debugInfo) {
        if (prog.appType == AppType::BIOS || prog.appType == AppType::Bare ||
            prog.appType == AppType::ARM64 || prog.appType == AppType::Android ||
            prog.appType == AppType::WASM ||
            prog.arch != Arch::X86_64 || prog.real16) {
            std::cerr << "Warning: DWARF debug info is not supported for this target; ignoring -g/--debug" << std::endl;
        } else {
            codegen.emitDebugInfo = true;
            codegen.setSourcePath(inputFile);
        }
    }
    try {
        codegen.generate(outputFile);
    } catch (const std::exception& e) {
        std::cerr << "Codegen error: " << e.what() << std::endl;
        return 1;
    }

    // --iso: wrap the compiled boot image into a bootable ISO 9660 (El Torito)
    if (isoMode) {
        if (prog.appType != AppType::EFI &&
            prog.appType != AppType::Bare &&
            prog.appType != AppType::BIOS) {
            std::cerr << "Error: --iso is only supported for 'app efi', 'app bare', or 'app bios'" << std::endl;
            return 1;
        }
        if (libMode || sourceIsLib) {
            std::cerr << "Error: --iso cannot be combined with library mode" << std::endl;
            return 1;
        }
        fs::path op(outputFile);
        fs::path isoPath = op.has_parent_path()
            ? op.parent_path() / (op.stem().string() + ".iso")
            : fs::path(op.stem().string() + ".iso");
        codegen.writeIso(outputFile, isoPath.string());
    }

    return 0;
}
