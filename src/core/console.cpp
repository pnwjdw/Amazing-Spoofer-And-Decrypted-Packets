#include "core/console.h"

#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <string>

namespace Core::Console {
namespace {

SRWLOCK g_lock = SRWLOCK_INIT;
bool g_open = false;

void EmitLine(const char* line)
{
    AcquireSRWLockExclusive(&g_lock);
    std::fputs(line, stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
    ReleaseSRWLockExclusive(&g_lock);
}

}

void Open()
{
    AcquireSRWLockExclusive(&g_lock);
    if (!g_open)
    {
        if (AllocConsole())
            SetConsoleTitleA("Amazing RP - encrypted packet logger");
        // Payload text is printed as UTF-8 (cp1251 is decoded on the way), so
        // the window has to interpret the bytes that way too.
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        if (freopen("CONOUT$", "w", stdout) != nullptr)
            setvbuf(stdout, nullptr, _IONBF, 0);
        g_open = true;
    }
    ReleaseSRWLockExclusive(&g_lock);
}

void Log(const char* format, ...)
{
    SYSTEMTIME now;
    GetLocalTime(&now);

    char stamp[16];
    std::snprintf(stamp, sizeof(stamp), "%02u:%02u:%02u.%03u",
                  now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);

    // Two passes: once to measure, once to render, so a stack buffer is enough
    // for every message we produce.
    va_list args;
    va_start(args, format);
    const int body = std::vsnprintf(nullptr, 0, format, args);
    va_end(args);
    if (body < 0)
        return;

    std::string line;
    line.reserve(static_cast<std::size_t>(body) + sizeof(stamp) + 4);
    line += '[';
    line += stamp;
    line += "] ";

    va_start(args, format);
    line.resize(line.size() + static_cast<std::size_t>(body));
    std::vsnprintf(line.data() + (line.size() - static_cast<std::size_t>(body)),
                   static_cast<std::size_t>(body) + 1, format, args);
    va_end(args);

    EmitLine(line.c_str());
}

}
