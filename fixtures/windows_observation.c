// SPDX-License-Identifier: GPL-3.0-or-later
// Windows guest qualification fixture. Use an isolated disposable desktop and a private working directory.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int local_working_directory(void) {
    wchar_t path[MAX_PATH];
    DWORD size = GetCurrentDirectoryW(MAX_PATH, path);
    if (size < 4 || size >= MAX_PATH || wcscmp(path + 1, L":\\ChameleonFixture") != 0)
        return 0;
    wchar_t root[] = {path[0], L':', L'\\', 0};
    if (GetDriveTypeW(root) != DRIVE_FIXED)
        return 0;
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY)
        && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
}

static int file_probe(const wchar_t *name) {
    const char text[] = "Chameleon\n";
    DWORD written = 0;
    HANDLE file = CreateFileW(name, GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return 0;
    BOOL complete = WriteFile(file, text, sizeof(text) - 1, &written, NULL);
    if (!CloseHandle(file) || !complete || written != sizeof(text) - 1)
        return 0;
    return GetFileAttributesW(name) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
}

static int registry_probe(void) {
    const wchar_t leaf[] = L"ChameleonFixtureProbe";
    HKEY parent, key;
    DWORD disposition = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY, &parent)
            != ERROR_SUCCESS)
        return 0;
    int ok = 0;
    if (RegCreateKeyExW(parent, leaf, 0, NULL, REG_OPTION_VOLATILE, KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                        NULL, &key, &disposition) == ERROR_SUCCESS) {
        // Keep the new volatile key for inspection until the guest profile is retired.
        // Never delete a key by name, which could target a replacement.
        ok = RegCloseKey(key) == ERROR_SUCCESS && disposition == REG_CREATED_NEW_KEY;
    }
    return RegCloseKey(parent) == ERROR_SUCCESS && ok;
}

static int bind_local(SOCKET sock, struct sockaddr_in *address, unsigned short port) {
    const BOOL exclusive = TRUE;
    int size = sizeof(*address);
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address->sin_port = htons(port);
    return setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) == 0
        && bind(sock, (struct sockaddr *)address, size) == 0
        && getsockname(sock, (struct sockaddr *)address, &size) == 0
        && size == sizeof(*address) && address->sin_family == AF_INET
        && address->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && address->sin_port != 0;
}

static int datagram_probe(void) {
    WSADATA data;
    const DWORD timeout = 2000;
    const char marker[] = "probe";
    char received[sizeof(marker)] = {0};
    struct sockaddr_in source = {0}, destination = {0}, peer = {0};
    int peer_size = sizeof(peer);
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return 0;
    SOCKET receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int ok = receiver != INVALID_SOCKET && sender != INVALID_SOCKET
        && bind_local(receiver, &destination, 43172) && bind_local(sender, &source, 0)
        && setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) == 0
        && setsockopt(sender, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout)) == 0
        && connect(sender, (struct sockaddr *)&destination, sizeof(destination)) == 0
        && send(sender, marker, sizeof(marker) - 1, 0) == sizeof(marker) - 1
        && recvfrom(receiver, received, sizeof(received), 0, (struct sockaddr *)&peer, &peer_size)
            == sizeof(marker) - 1
        && peer_size == sizeof(peer) && peer.sin_family == AF_INET
        && peer.sin_addr.s_addr == source.sin_addr.s_addr && peer.sin_port == source.sin_port
        && memcmp(received, marker, sizeof(marker) - 1) == 0;
    if (sender != INVALID_SOCKET && closesocket(sender) != 0)
        ok = 0;
    if (receiver != INVALID_SOCKET && closesocket(receiver) != 0)
        ok = 0;
    return WSACleanup() == 0 && ok;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 2 || (wcscmp(argv[1], L"--control") && wcscmp(argv[1], L"--changed")))
        return 2;
    int changed = wcscmp(argv[1], L"--changed") == 0;
    if (!local_working_directory() || !file_probe(L"chameleon-control.tmp"))
        return 3;
    if (!registry_probe())
        return 4;
    if (!datagram_probe())
        return 5;
    if (changed && !file_probe(L"chameleon-changed.tmp"))
        return 6;
    if (printf("{\"schema_version\":1,\"fixture\":\"windows-observation\",\"condition\":\"%s\"}\n",
               changed ? "changed" : "control") < 0 || fflush(stdout) != 0)
        return 7;
    return 0;
}
