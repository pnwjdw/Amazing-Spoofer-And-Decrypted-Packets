#pragma once

namespace Core::Console {

// Allocates a console window and redirects the CRT streams into it.
void Open();

// Writes one timestamped line. Safe to call from any thread.
void Log(const char* format, ...);

}
