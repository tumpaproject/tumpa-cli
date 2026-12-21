/* Linux PC/SC shim for test_piv_agent.py. Each connection carries raw APDUs
 * and one-byte transaction events to a simulated reader in the test cwd. */
#include <assert.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <winscard.h>

LONG SCardEstablishContext(DWORD scope, LPCVOID a, LPCVOID b, LPSCARDCONTEXT out) {
    *out = 1;
    return SCARD_S_SUCCESS;
}

LONG SCardReleaseContext(SCARDCONTEXT ctx) {
    return SCARD_S_SUCCESS;
}

LONG SCardListReaders(SCARDCONTEXT ctx, LPCSTR group, LPSTR out, LPDWORD size) {
    static const char names[] = "A\0B\0";
    if (out) {
        assert(*size >= sizeof(names));
        memcpy(out, names, sizeof(names));
    }
    *size = sizeof(names);
    return SCARD_S_SUCCESS;
}

static DWORD state(const char *name) {
    if (access(name, F_OK)) return SCARD_STATE_EMPTY;
    if (access("exclusive", F_OK)) return SCARD_STATE_PRESENT;
    return SCARD_STATE_PRESENT | SCARD_STATE_EXCLUSIVE;
}

LONG SCardGetStatusChange(SCARDCONTEXT ctx, DWORD timeout,
                          SCARD_READERSTATE *readers, DWORD count) {
    assert(timeout == 0);
    for (DWORD i = 0; i < count; i++)
        readers[i].dwEventState = state(readers[i].szReader) | SCARD_STATE_CHANGED;
    return SCARD_S_SUCCESS;
}

LONG SCardConnect(SCARDCONTEXT ctx, LPCSTR name, DWORD share, DWORD proto,
                  LPSCARDHANDLE handle, LPDWORD active) {
    assert(share == SCARD_SHARE_SHARED);
    if (state(name) == SCARD_STATE_EMPTY) return SCARD_E_NO_SMARTCARD;
    if (state(name) & SCARD_STATE_EXCLUSIVE) return SCARD_E_SHARING_VIOLATION;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    assert(strlen(name) == 1);
    addr.sun_path[0] = *name;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    *handle = fd;
    *active = SCARD_PROTOCOL_T1;
    return SCARD_S_SUCCESS;
}

LONG SCardTransmit(SCARDHANDLE handle, const SCARD_IO_REQUEST *pci, LPCBYTE cmd,
                   DWORD len, SCARD_IO_REQUEST *recv_pci, LPBYTE out, LPDWORD size) {
    if (send(handle, cmd, len, MSG_NOSIGNAL) < 0) return SCARD_W_REMOVED_CARD;
    ssize_t n = recv(handle, out, *size, MSG_TRUNC);
    if (n <= 0) return SCARD_W_REMOVED_CARD;
    assert((DWORD)n <= *size);
    *size = n;
    return SCARD_S_SUCCESS;
}

static LONG event(SCARDHANDLE handle, BYTE kind) {
    BYTE reply;
    DWORD size = 1;
    LONG rv = SCardTransmit(handle, NULL, &kind, 1, NULL, &reply, &size);
    if (rv != SCARD_S_SUCCESS) return rv;
    return reply == 'R' ? SCARD_W_RESET_CARD : SCARD_S_SUCCESS;
}

LONG SCardBeginTransaction(SCARDHANDLE handle) {
    return event(handle, '[');
}

LONG SCardEndTransaction(SCARDHANDLE handle, DWORD disposition) {
    assert(disposition == SCARD_LEAVE_CARD);
    return event(handle, ']');
}

LONG SCardReconnect(SCARDHANDLE handle, DWORD share, DWORD proto,
                    DWORD disposition, LPDWORD active) {
    assert(disposition == SCARD_LEAVE_CARD);
    *active = SCARD_PROTOCOL_T1;
    return event(handle, 'R');
}

LONG SCardDisconnect(SCARDHANDLE handle, DWORD disposition) {
    close(handle);
    return SCARD_S_SUCCESS;
}

LONG SCardControl(SCARDHANDLE handle, DWORD cmd, LPCVOID in, DWORD len,
                  LPVOID out, DWORD size, LPDWORD count) {
    return SCARD_E_UNSUPPORTED_FEATURE;
}
