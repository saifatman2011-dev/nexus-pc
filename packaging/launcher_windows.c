/*
 * NEXUS PC - Native Windows Launcher / Installer Bootstrap (x86_64 PE32+)
 * Double-clicking NexusPC.exe runs Run_NEXUS_PC.bat if installed,
 * or launches Install_NEXUS_PC.bat for first-time setup.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

static int file_exists_w(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmdLine, int showCmd) {
    (void)hInst; (void)hPrev; (void)cmdLine; (void)showCmd;

    wchar_t exe_dir[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        MessageBoxW(NULL, L"Unable to resolve NEXUS PC directory.", L"NEXUS PC", MB_ICONERROR);
        return 1;
    }

    // Strip filename to get directory
    for (int i = (int)len - 1; i >= 0; --i) {
        if (exe_dir[i] == L'\\' || exe_dir[i] == L'/') {
            exe_dir[i] = L'\0';
            break;
        }
    }

    wchar_t venv_py[MAX_PATH];
    wchar_t run_bat[MAX_PATH];
    wchar_t install_bat[MAX_PATH];
    wsprintfW(venv_py, L"%s\\.venv\\Scripts\\pythonw.exe", exe_dir);
    wsprintfW(run_bat, L"%s\\Run_NEXUS_PC.bat", exe_dir);
    wsprintfW(install_bat, L"%s\\Install_NEXUS_PC.bat", exe_dir);

    if (file_exists_w(venv_py) && file_exists_w(run_bat)) {
        ShellExecuteW(NULL, L"open", run_bat, NULL, exe_dir, SW_HIDE);
        return 0;
    }

    if (file_exists_w(install_bat)) {
        ShellExecuteW(NULL, L"open", install_bat, NULL, exe_dir, SW_SHOWNORMAL);
        return 0;
    }

    MessageBoxW(
        NULL,
        L"Install_NEXUS_PC.bat or Run_NEXUS_PC.bat was not found next to NexusPC.exe.\n"
        L"Please extract the full NEXUS_PC_Windows_Setup.zip archive first.",
        L"NEXUS PC",
        MB_ICONWARNING
    );
    return 1;
}
