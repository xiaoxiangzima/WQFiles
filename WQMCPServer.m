//
//  WQMCPServer.m
//  WQ Files
//
//  Local read-only Model Context Protocol (MCP) server over HTTP on
//  127.0.0.1, protected with a Bearer token stored in the keychain.
//  Uses WQAccess (worse_query / hotd0g) for the same file access as the app.
//  Optionally plays silent audio so iOS keeps the app alive while the user
//  switches to another app (single-device use).
//

#import "WQMCPServer.h"
#import "WQAccess.h"
#import "WQAccessSafety.h"
#import "WQLaunchServices.h"
#import "WQLocalization.h"
#import "WQUI.h"
#import "WQShortcuts.h"

#import <AVFoundation/AVFoundation.h>
#import <mach/mach.h>
#import <Security/Security.h>
#import <arpa/inet.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <netinet/in.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <unistd.h>

#pragma mark - Preferences and token

static NSString *const kWQMCPPortPref = @"WQMCPPort";
static NSString *const kWQMCPEnabledPref = @"WQMCPEnabled";
static NSString *const kWQMCPKeepAlivePref = @"WQMCPKeepAlive";
static NSString *const kWQMCPTokenPref = @"WQMCPToken";

static const uint16_t kWQMCPDefaultPort = 9271;

uint16_t wq_mcp_port(void)
{
    NSInteger stored = [NSUserDefaults.standardUserDefaults integerForKey:kWQMCPPortPref];
    if (stored < 1024 || stored > 65535) return kWQMCPDefaultPort;
    return (uint16_t)stored;
}

void wq_mcp_set_port(uint16_t port)
{
    if (port < 1024) port = kWQMCPDefaultPort;
    [NSUserDefaults.standardUserDefaults setInteger:port forKey:kWQMCPPortPref];
}

BOOL wq_mcp_autostart_enabled(void)
{
    return [NSUserDefaults.standardUserDefaults boolForKey:kWQMCPEnabledPref];
}

void wq_mcp_set_autostart_enabled(BOOL enabled)
{
    [NSUserDefaults.standardUserDefaults setBool:enabled forKey:kWQMCPEnabledPref];
}

BOOL wq_mcp_keepalive_enabled(void)
{
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults objectForKey:kWQMCPKeepAlivePref] == nil) return YES;
    return [defaults boolForKey:kWQMCPKeepAlivePref];
}

static NSDictionary *WQMCPTokenQuery(void)
{
    return @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService: @"WQFiles.MCP",
             (__bridge id)kSecAttrAccount: @"bearer"};
}

static NSString *WQMCPRandomToken(void)
{
    uint8_t bytes[32];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof bytes, bytes) != errSecSuccess)
        arc4random_buf(bytes, sizeof bytes);
    NSMutableString *hex = [NSMutableString stringWithCapacity:sizeof bytes * 2];
    for (size_t i = 0; i < sizeof bytes; i++) [hex appendFormat:@"%02x", (unsigned)bytes[i]];
    return hex;
}

NSString *wq_mcp_regenerate_token(void)
{
    NSString *token = WQMCPRandomToken();
    SecItemDelete((__bridge CFDictionaryRef)WQMCPTokenQuery());
    [NSUserDefaults.standardUserDefaults removeObjectForKey:kWQMCPTokenPref];
    NSMutableDictionary *item = [WQMCPTokenQuery() mutableCopy];
    item[(__bridge id)kSecValueData] = [token dataUsingEncoding:NSUTF8StringEncoding];
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    if (SecItemAdd((__bridge CFDictionaryRef)item, NULL) != errSecSuccess)
        [NSUserDefaults.standardUserDefaults setObject:token forKey:kWQMCPTokenPref];
    return token;
}

NSString *wq_mcp_token(void)
{
    NSString *stored = [NSUserDefaults.standardUserDefaults stringForKey:kWQMCPTokenPref];
    if (stored.length) return stored;
    NSMutableDictionary *query = [WQMCPTokenQuery() mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *token = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (token.length) return token;
    }
    return wq_mcp_regenerate_token();
}

#pragma mark - JSON and HTTP helpers

static NSString *WQMCPISOString(NSDate *date)
{
    if (!date) return @"";
    NSISO8601DateFormatter *formatter = [NSISO8601DateFormatter new];
    formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime | NSISO8601DateFormatWithFractionalSeconds;
    return [formatter stringFromDate:date] ?: @"";
}

static NSData *WQMCPJSONData(id object)
{
    NSError *error = nil;
    NSData *data = nil;
    @try {
        data = [NSJSONSerialization dataWithJSONObject:object options:0 error:&error];
    } @catch (NSException *exception) {
        (void)exception;
        data = nil;
    }
    if (data) return data;
    NSString *fallback = @"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"JSON serialization failed\"}}";
    return [fallback dataUsingEncoding:NSUTF8StringEncoding];
}

static id WQMCPJSONSafe(id value)
{
    if ([value isKindOfClass:NSDictionary.class]) {
        NSDictionary *dictionary = value;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:dictionary.count];
        for (id key in dictionary) {
            NSString *name = [key isKindOfClass:NSString.class] ? key : [key description];
            out[name] = WQMCPJSONSafe(dictionary[key]);
        }
        return out;
    }
    if ([value isKindOfClass:NSArray.class]) {
        NSArray *array = value;
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:array.count];
        for (id item in array) [out addObject:WQMCPJSONSafe(item)];
        return out;
    }
    if ([value isKindOfClass:NSDate.class]) return WQMCPISOString(value);
    if ([value isKindOfClass:NSData.class]) {
        NSData *data = value;
        return @{@"base64": [data base64EncodedStringWithOptions:0], @"length": @(data.length)};
    }
    if ([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class] || [value isKindOfClass:NSNull.class]) return value;
    return [value description] ?: @"";
}

static NSDictionary *WQMCPToolText(id object, BOOL isError)
{
    id safe = WQMCPJSONSafe(object);
    NSString *text = nil;
    NSData *data = nil;
    @try {
        data = [NSJSONSerialization dataWithJSONObject:safe options:NSJSONWritingPrettyPrinted error:nil];
    } @catch (NSException *exception) {
        (void)exception;
        data = nil;
    }
    if (data) text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!text) text = [safe description] ?: @"{}";
    return @{@"content": @[@{@"type": @"text", @"text": text}], @"isError": @(isError)};
}

static NSDictionary *WQMCPToolError(NSString *message)
{
    return WQMCPToolText(@{@"error": message ?: @"Unknown error"}, YES);
}

static NSDictionary *WQMCPRPCResult(id idValue, id result)
{
    return @{@"jsonrpc": @"2.0", @"id": idValue ?: NSNull.null, @"result": result ?: NSNull.null};
}

static NSDictionary *WQMCPRPCError(id idValue, NSInteger code, NSString *message)
{
    return @{@"jsonrpc": @"2.0", @"id": idValue ?: NSNull.null,
             @"error": @{@"code": @(code), @"message": message ?: @""}};
}

static BOOL WQMCPSendAll(int fd, const void *bytes, size_t length)
{
    const uint8_t *p = bytes;
    while (length > 0) {
        ssize_t n = send(fd, p, length, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        p += n;
        length -= (size_t)n;
    }
    return YES;
}

static void WQMCPSendResponse(int fd, int status, NSString *reason, NSString *contentType,
                              NSData *body, NSDictionary<NSString *, NSString *> *extraHeaders)
{
    NSMutableString *head = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n", status, reason];
    if (contentType.length) [head appendFormat:@"Content-Type: %@\r\n", contentType];
    [head appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
    [head appendString:@"Connection: close\r\nCache-Control: no-store\r\n"];
    for (NSString *key in extraHeaders) [head appendFormat:@"%@: %@\r\n", key, extraHeaders[key]];
    [head appendString:@"\r\n"];
    NSData *headData = [head dataUsingEncoding:NSUTF8StringEncoding];
    WQMCPSendAll(fd, headData.bytes, headData.length);
    if (body.length) WQMCPSendAll(fd, body.bytes, body.length);
}

static NSData *WQMCPPlainResponse(NSString *text)
{
    return [text dataUsingEncoding:NSUTF8StringEncoding];
}

#pragma mark - Parameter helpers

static NSString *WQMCPCanonicalPath(id value, NSString **errorText)
{
    if (![value isKindOfClass:NSString.class] || [(NSString *)value length] == 0) {
        if (errorText) *errorText = @"Missing required string parameter: path";
        return nil;
    }
    NSString *path = value;
    if (![path hasPrefix:@"/"]) {
        if (errorText) *errorText = @"Path must be absolute (start with /)";
        return nil;
    }
    unichar zero = 0;
    if ([path rangeOfString:[NSString stringWithCharacters:&zero length:1]].location != NSNotFound) {
        if (errorText) *errorText = @"Invalid path";
        return nil;
    }
    path = WQCanonicalVarPath(path);
    while (path.length > 1 && [path hasSuffix:@"/"]) path = [path substringToIndex:path.length - 1];
    return path;
}

static NSInteger WQMCPIntegerParam(NSDictionary *params, NSString *key, NSInteger fallback,
                                   NSInteger minimum, NSInteger maximum)
{
    id value = params[key];
    NSInteger result = fallback;
    if ([value isKindOfClass:NSNumber.class]) result = [(NSNumber *)value integerValue];
    if (result < minimum) result = minimum;
    if (result > maximum) result = maximum;
    return result;
}

static BOOL WQMCPBoolParam(NSDictionary *params, NSString *key, BOOL fallback)
{
    id value = params[key];
    if ([value isKindOfClass:NSNumber.class]) return [(NSNumber *)value boolValue];
    if ([value isKindOfClass:NSString.class]) {
        NSString *text = [(NSString *)value lowercaseString];
        if ([text isEqualToString:@"true"] || [text isEqualToString:@"1"] || [text isEqualToString:@"yes"]) return YES;
        if ([text isEqualToString:@"false"] || [text isEqualToString:@"0"] || [text isEqualToString:@"no"]) return NO;
    }
    return fallback;
}

#pragma mark - Tool schema

static NSDictionary *WQMCPStringProperty(NSString *description)
{
    return @{@"type": @"string", @"description": description};
}

static NSDictionary *WQMCPIntegerProperty(NSString *description, NSInteger minimum, NSInteger maximum)
{
    return @{@"type": @"integer", @"description": description, @"minimum": @(minimum), @"maximum": @(maximum)};
}

static NSDictionary *WQMCPBooleanProperty(NSString *description)
{
    return @{@"type": @"boolean", @"description": description};
}

static NSDictionary *WQMCPTool(NSString *name, NSString *description, NSDictionary<NSString *, id> *properties,
                               NSArray<NSString *> *required)
{
    NSMutableDictionary *schema = [NSMutableDictionary dictionary];
    schema[@"type"] = @"object";
    schema[@"properties"] = properties ?: @{};
    if (required.count) schema[@"required"] = required;
    schema[@"additionalProperties"] = @NO;
    return @{@"name": name, @"description": description, @"inputSchema": schema};
}

static NSArray<NSDictionary *> *WQMCPToolList(void)
{
    return @[
        WQMCPTool(@"wq_status",
                  @"Return the local MCP server state and WQ Files' sandbox access route (read-only).",
                  @{}, nil),
        WQMCPTool(@"wq_roots",
                  @"List the well-known iOS container roots WQ Files can open (read-only).",
                  @{}, nil),
        WQMCPTool(@"wq_list_dir",
                  @"List a folder: entry names, types, sizes, modification dates and readability. Read-only. Returns a page of entries.",
                  @{@"path": WQMCPStringProperty(@"Absolute folder path, e.g. /private/var/mobile/Containers/Data/Application"),
                    @"offset": WQMCPIntegerProperty(@"Zero-based index of the first entry to return (default 0).", 0, INT_MAX),
                    @"limit": WQMCPIntegerProperty(@"Maximum entries to return (default 200, at most 1000).", 1, 1000)},
                  @[@"path"]),
        WQMCPTool(@"wq_stat",
                  @"Return metadata of a file or folder: type, size, allocated size, mode, owner, timestamps and readability. Does not follow a final symbolic link. Read-only.",
                  @{@"path": WQMCPStringProperty(@"Absolute file or folder path")},
                  @[@"path"]),
        WQMCPTool(@"wq_read_file",
                  @"Read a byte range of a regular file. Text is returned as UTF-8, binary as Base64. Use offset and maxBytes to page through large files. Read-only.",
                  @{@"path": WQMCPStringProperty(@"Absolute file path"),
                    @"offset": WQMCPIntegerProperty(@"Byte offset to start reading at (default 0).", 0, INT_MAX),
                    @"maxBytes": WQMCPIntegerProperty(@"Maximum bytes to read (default 65536, at most 1048576).", 1, 1048576),
                    @"encoding": @{@"type": @"string",
                                   @"description": @"auto (default): UTF-8 if the bytes look like text, Base64 otherwise; utf8; base64.",
                                   @"enum": @[@"auto", @"utf8", @"base64"]}},
                  @[@"path"]),
        WQMCPTool(@"wq_read_plist",
                  @"Read and parse a property list (.plist) file and return it as JSON. Data values become {base64, length}, dates become ISO 8601 strings. Read-only.",
                  @{@"path": WQMCPStringProperty(@"Absolute .plist path")},
                  @[@"path"]),
        WQMCPTool(@"wq_list_apps",
                  @"List installed apps and their containers from the LaunchServices database: data containers (default), app bundles, or app group folders, with bundle ids and display names. Read-only.",
                  @{@"kind": @{@"type": @"string",
                               @"description": @"data (default), bundle, appgroup or all.",
                               @"enum": @[@"data", @"bundle", @"appgroup", @"all"]},
                    @"offset": WQMCPIntegerProperty(@"Zero-based index of the first item (default 0).", 0, INT_MAX),
                    @"limit": WQMCPIntegerProperty(@"Maximum items to return (default 200, at most 1000).", 1, 1000)},
                  nil),
        WQMCPTool(@"wq_search",
                  @"Search a folder tree for names containing a substring (case-insensitive). Symbolic links are not followed. Read-only.",
                  @{@"path": WQMCPStringProperty(@"Absolute folder path to search"),
                    @"query": WQMCPStringProperty(@"Substring to look for in file and folder names"),
                    @"maxDepth": WQMCPIntegerProperty(@"How many folder levels to descend (default 4, at most 8).", 0, 8),
                    @"limit": WQMCPIntegerProperty(@"Maximum matches to return (default 100, at most 500).", 1, 500),
                    @"includeFiles": WQMCPBooleanProperty(@"Include files in the results (default true)."),
                    @"includeDirs": WQMCPBooleanProperty(@"Include folders in the results (default true).")},
                  @[@"path", @"query"]),
        WQMCPTool(@"wq_clean_caches",
                  @"Clear one app's Library/Caches and tmp folders (the same cleaning as WQ Files' Clean App Caches). Needs Settings → Allow Shortcuts to Change Files and Allow Deleting; refused otherwise. Destructive.",
                  @{@"bundleId": WQMCPStringProperty(@"Bundle id of the app or extension, e.g. com.apple.SleepLockScreen")},
                  @[@"bundleId"]),
        WQMCPTool(@"wq_clean_all_caches",
                  @"Clear Library/Caches and tmp for every app and extension (WQ Files' Clean All App Caches; Excluded Apps are skipped and WQ Files itself is never cleaned). Needs Settings → Allow Shortcuts to Change Files and Allow Deleting; refused otherwise. Destructive; can take minutes.",
                  @{}, nil),
        WQMCPTool(@"wq_system_info",
                  @"Return system RAM (total, used, available, active, wired, compressed, usedPercent) and disk storage (total, used, available, usedPercent). Read-only.",
                  @{}, nil),
        WQMCPTool(@"wq_cache_estimate",
                  @"Estimate total reclaimable cache bytes across all apps and extensions (Library/Caches and tmp, skipping Excluded Apps and WQ Files itself) plus top apps. Read-only.",
                  @{@"maxApps": WQMCPIntegerProperty(@"Maximum top apps to include (default 5, at most 20).", 1, 20)},
                  nil),
    ];
}

#pragma mark - Server

@implementation WQMCPServer {
    int _listenFD;
    dispatch_source_t _acceptSource;
    dispatch_queue_t _workQueue;
    NSMutableArray<NSString *> *_recentLogs;
    AVAudioPlayer *_keepAlivePlayer;
    NSTimer *_keepAliveTimer;
    NSTimeInterval _keepAliveDeadline;
    BOOL _keepAliveExpired;
    BOOL _running;
    uint16_t _port;
    NSUInteger _requestCount;
    NSDate *_startedAt;
}

+ (instancetype)sharedServer
{
    static WQMCPServer *server;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ server = [WQMCPServer new]; });
    return server;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _listenFD = -1;
        _recentLogs = [NSMutableArray array];
        _workQueue = dispatch_queue_create("wqfiles.mcp.work", DISPATCH_QUEUE_SERIAL);
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(audioSessionInterrupted:)
                                                   name:AVAudioSessionInterruptionNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(applicationDidEnterBackground:)
                                                   name:UIApplicationDidEnterBackgroundNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(applicationDidBecomeActive:)
                                                   name:UIApplicationDidBecomeActiveNotification object:nil];
    }
    return self;
}

- (BOOL)isRunning { @synchronized (self) { return _running; } }
- (uint16_t)port { @synchronized (self) { return _port ?: wq_mcp_port(); } }
- (NSUInteger)requestCount { @synchronized (self) { return _requestCount; } }
- (NSDate *)startedAt { @synchronized (self) { return _startedAt; } }
- (NSString *)endpointURL { return [NSString stringWithFormat:@"http://127.0.0.1:%u/mcp", (unsigned)self.port]; }
- (NSArray<NSString *> *)recentLogs { @synchronized (_recentLogs) { return [_recentLogs copy]; } }

- (void)appendLog:(NSString *)line
{
    NSString *stamped = [NSString stringWithFormat:@"%@  %@", WQMCPISOString(NSDate.date), line];
    @synchronized (_recentLogs) {
        [_recentLogs insertObject:stamped atIndex:0];
        while (_recentLogs.count > 40) [_recentLogs removeLastObject];
    }
    wq_log(@"mcp: %@", line);
}

- (BOOL)start:(NSString **)errorText
{
    @synchronized (self) {
        if (_running) return YES;
        uint16_t port = wq_mcp_port();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            if (errorText) *errorText = [NSString stringWithFormat:@"socket() failed: %s", strerror(errno)];
            return NO;
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in address;
        memset(&address, 0, sizeof address);
        address.sin_len = (uint8_t)sizeof address;
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd, (struct sockaddr *)&address, sizeof address) != 0) {
            if (errorText) *errorText = [NSString stringWithFormat:@"Could not listen on 127.0.0.1:%u: %s", (unsigned)port, strerror(errno)];
            close(fd);
            return NO;
        }
        if (listen(fd, 16) != 0) {
            if (errorText) *errorText = [NSString stringWithFormat:@"listen() failed: %s", strerror(errno)];
            close(fd);
            return NO;
        }
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        _listenFD = fd;
        _port = port;
        _requestCount = 0;
        _startedAt = [NSDate date];
        dispatch_queue_t acceptQueue = dispatch_queue_create("wqfiles.mcp.accept", DISPATCH_QUEUE_SERIAL);
        _acceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, acceptQueue);
        __weak typeof(self) weakSelf = self;
        dispatch_source_set_event_handler(_acceptSource, ^{ [weakSelf acceptPending]; });
        dispatch_source_set_cancel_handler(_acceptSource, ^{ close(fd); });
        dispatch_resume(_acceptSource);
        _running = YES;
        [self appendLog:[NSString stringWithFormat:@"listening on %@", self.endpointURL]];
    }
    if (wq_mcp_keepalive_enabled()) {
        [self resetKeepAliveWindow];
        [self startKeepAlive];
    }
    return YES;
}

- (void)stop
{
    dispatch_source_t source = nil;
    @synchronized (self) {
        if (!_running && !_acceptSource) return;
        _running = NO;
        source = _acceptSource;
        _acceptSource = nil;
        _listenFD = -1;
        _startedAt = nil;
        [self appendLog:@"stopped"];
    }
    [self stopKeepAlive];
    if (source) {
        dispatch_source_cancel(source);
    }
}

#pragma mark Accepting connections

- (void)acceptPending
{
    int listenFD = -1;
    @synchronized (self) { listenFD = _listenFD; }
    if (listenFD < 0) return;
    for (;;) {
        struct sockaddr_in peer;
        socklen_t peerLength = sizeof peer;
        int client = accept(listenFD, (struct sockaddr *)&peer, &peerLength);
        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        // Accepted sockets inherit O_NONBLOCK from the non-blocking listener on
        // Darwin. Restore blocking mode so the first recv waits for the request
        // instead of failing with EAGAIN and closing the connection.
        int clientFlags = fcntl(client, F_GETFL, 0);
        if (clientFlags >= 0) fcntl(client, F_SETFL, clientFlags & ~O_NONBLOCK);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            [self handleConnection:client];
        });
    }
}

- (void)handleConnection:(int)fd
{
    struct timeval timeout = { .tv_sec = 20, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);

    NSMutableData *buffer = [NSMutableData data];
    NSData *headerMarker = [NSData dataWithBytes:"\r\n\r\n" length:4];
    const NSUInteger maxHeaderBytes = 32 * 1024;
    const NSUInteger maxBodyBytes = 4 * 1024 * 1024;
    NSRange headerRange = NSMakeRange(NSNotFound, 0);
    while (headerRange.location == NSNotFound) {
        if (buffer.length > maxHeaderBytes) {
            WQMCPSendResponse(fd, 431, @"Request Header Fields Too Large", @"text/plain; charset=utf-8",
                              WQMCPPlainResponse(@"Request headers too large"), nil);
            close(fd);
            return;
        }
        char chunk[4096];
        ssize_t n = recv(fd, chunk, sizeof chunk, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) { usleep(2000); continue; }
        if (n <= 0) { close(fd); return; }
        [buffer appendBytes:chunk length:(NSUInteger)n];
        headerRange = [buffer rangeOfData:headerMarker options:0 range:NSMakeRange(0, buffer.length)];
    }

    NSData *headerData = [buffer subdataWithRange:NSMakeRange(0, headerRange.location)];
    NSString *headerString = [[NSString alloc] initWithData:headerData encoding:NSUTF8StringEncoding];
    if (!headerString) {
        WQMCPSendResponse(fd, 400, @"Bad Request", @"text/plain; charset=utf-8", WQMCPPlainResponse(@"Invalid headers"), nil);
        close(fd);
        return;
    }
    NSArray<NSString *> *lines = [headerString componentsSeparatedByString:@"\r\n"];
    NSArray<NSString *> *requestParts = lines.count ? [lines.firstObject componentsSeparatedByString:@" "] : @[];
    if (requestParts.count < 3) {
        WQMCPSendResponse(fd, 400, @"Bad Request", @"text/plain; charset=utf-8", WQMCPPlainResponse(@"Invalid request line"), nil);
        close(fd);
        return;
    }
    NSString *method = requestParts[0];
    NSString *target = requestParts[1];
    NSString *pathOnly = [target componentsSeparatedByString:@"?"].firstObject ?: target;

    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *line = lines[i];
        NSRange colon = [line rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        NSString *key = [[line substringToIndex:colon.location] lowercaseString];
        NSString *value = [[line substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        headers[key] = value;
    }

    NSUInteger contentLength = 0;
    NSString *lengthText = headers[@"content-length"];
    if (lengthText.length) {
        long long parsed = strtoll(lengthText.UTF8String, NULL, 10);
        if (parsed > 0) contentLength = (NSUInteger)parsed;
    }
    if (contentLength > maxBodyBytes) {
        WQMCPSendResponse(fd, 413, @"Payload Too Large", @"text/plain; charset=utf-8", WQMCPPlainResponse(@"Request body too large"), nil);
        close(fd);
        return;
    }

    NSUInteger bodyStart = headerRange.location + 4;
    NSMutableData *body = [NSMutableData dataWithData:[buffer subdataWithRange:NSMakeRange(bodyStart, buffer.length - bodyStart)]];
    while (body.length < contentLength) {
        char chunk[16384];
        ssize_t n = recv(fd, chunk, sizeof chunk, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) { usleep(2000); continue; }
        if (n <= 0) break;
        [body appendBytes:chunk length:(NSUInteger)n];
    }
    if (body.length > contentLength) body.length = contentLength;

    @synchronized (self) { _requestCount += 1; }

    // Every endpoint requires the Bearer token.
    NSString *authorization = headers[@"authorization"];
    NSString *expected = wq_mcp_token();
    NSString *provided = nil;
    if ([authorization hasPrefix:@"Bearer "] || [authorization hasPrefix:@"bearer "])
        provided = [[authorization substringFromIndex:7] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (!provided.length || !expected.length || ![provided isEqualToString:expected]) {
        NSData *body401 = WQMCPJSONData(@{@"error": @"unauthorized"});
        WQMCPSendResponse(fd, 401, @"Unauthorized", @"application/json; charset=utf-8", body401,
                          @{@"WWW-Authenticate": @"Bearer realm=\"WQFiles-MCP\""});
        [self appendLog:[NSString stringWithFormat:@"401 %@ %@", method, pathOnly]];
        close(fd);
        return;
    }

    if (![pathOnly isEqualToString:@"/mcp"]) {
        WQMCPSendResponse(fd, 404, @"Not Found", @"application/json; charset=utf-8",
                          WQMCPJSONData(@{@"error": @"not found", @"endpoint": @"/mcp"}), nil);
        close(fd);
        return;
    }
    if (![method isEqualToString:@"POST"]) {
        WQMCPSendResponse(fd, 405, @"Method Not Allowed", @"application/json; charset=utf-8",
                          WQMCPJSONData(@{@"error": @"method not allowed"}), @{@"Allow": @"POST"});
        close(fd);
        return;
    }

    id message = nil;
    NSError *jsonError = nil;
    if (body.length) message = [NSJSONSerialization JSONObjectWithData:body options:0 error:&jsonError];
    if (![message isKindOfClass:NSDictionary.class]) {
        NSData *payload = WQMCPJSONData(WQMCPRPCError(nil, -32700, @"Parse error"));
        WQMCPSendResponse(fd, 200, @"OK", @"application/json; charset=utf-8", payload, nil);
        [self appendLog:@"400 parse error"];
        close(fd);
        return;
    }

    NSInteger status = 200;
    NSData *response = nil;
    NSString *summary = [message[@"method"] isKindOfClass:NSString.class] ? message[@"method"] : @"?";
    if ([summary isEqualToString:@"tools/call"]) {
        id params = message[@"params"];
        if ([params isKindOfClass:NSDictionary.class] && [params[@"name"] isKindOfClass:NSString.class])
            summary = [NSString stringWithFormat:@"tools/call %@", params[@"name"]];
    }
    response = [self handleRPCMessage:message status:&status];
    if (status == 202 || !response.length) {
        WQMCPSendResponse(fd, 202, @"Accepted", nil, [NSData data], nil);
    } else {
        WQMCPSendResponse(fd, (int)status, @"OK", @"application/json; charset=utf-8", response, nil);
    }
    [self appendLog:[NSString stringWithFormat:@"%ld %@", (long)status, summary]];
    close(fd);
}

#pragma mark JSON-RPC

- (NSData *)handleRPCMessage:(NSDictionary *)message status:(NSInteger *)statusOut
{
    id idValue = message[@"id"];
    id methodValue = message[@"method"];
    if (![methodValue isKindOfClass:NSString.class]) {
        *statusOut = 200;
        return WQMCPJSONData(WQMCPRPCError(idValue, -32600, @"Invalid Request: missing method"));
    }
    NSString *method = methodValue;
    id rawParams = message[@"params"];
    NSDictionary *params = [rawParams isKindOfClass:NSDictionary.class] ? rawParams : @{};

    // A request without an id is a notification: accepted, no response body.
    if (idValue == nil) {
        *statusOut = 202;
        return nil;
    }

    if ([method isEqualToString:@"initialize"]) {
        NSString *requested = [params[@"protocolVersion"] isKindOfClass:NSString.class] ? params[@"protocolVersion"] : @"2025-03-26";
        NSSet<NSString *> *known = [NSSet setWithArray:@[@"2024-11-05", @"2025-03-26", @"2025-06-18"]];
        NSString *version = [known containsObject:requested] ? requested : @"2025-03-26";
        NSDictionary *result = @{
            @"protocolVersion": version,
            @"capabilities": @{@"tools": @{}},
            @"serverInfo": @{@"name": @"wqfiles-mcp", @"version": @"1.0.0"},
            @"instructions": @"Read-only access to the iOS file system through WQ Files (worse_query / hotd0g). "
                             @"Paths are absolute, e.g. /private/var/mobile/Containers/Data/Application. "
                             @"Use wq_list_apps and wq_roots to locate containers, wq_list_dir to browse, wq_stat for metadata, "
                             @"wq_read_file for text or Base64 chunks, wq_read_plist for property lists and wq_search for names."
        };
        *statusOut = 200;
        return WQMCPJSONData(WQMCPRPCResult(idValue, result));
    }
    if ([method isEqualToString:@"ping"]) {
        *statusOut = 200;
        return WQMCPJSONData(WQMCPRPCResult(idValue, @{}));
    }
    if ([method isEqualToString:@"tools/list"]) {
        *statusOut = 200;
        return WQMCPJSONData(WQMCPRPCResult(idValue, @{@"tools": WQMCPToolList()}));
    }
    if ([method isEqualToString:@"tools/call"]) {
        NSString *toolName = [params[@"name"] isKindOfClass:NSString.class] ? params[@"name"] : nil;
        if (!toolName.length) {
            *statusOut = 200;
            return WQMCPJSONData(WQMCPRPCError(idValue, -32602, @"Missing tool name"));
        }
        NSDictionary *arguments = [params[@"arguments"] isKindOfClass:NSDictionary.class] ? params[@"arguments"] : @{};
        __block NSDictionary *result = nil;
        __weak typeof(self) weakSelf = self;
        dispatch_sync(_workQueue, ^{
            result = [weakSelf callTool:toolName arguments:arguments];
        });
        *statusOut = 200;
        return WQMCPJSONData(WQMCPRPCResult(idValue, result ?: WQMCPToolError(@"No result")));
    }
    *statusOut = 200;
    return WQMCPJSONData(WQMCPRPCError(idValue, -32601, [NSString stringWithFormat:@"Method not found: %@", method]));
}

#pragma mark Tools

- (NSDictionary *)callTool:(NSString *)name arguments:(NSDictionary *)arguments
{
    if ([name isEqualToString:@"wq_status"]) return [self toolStatus];
    if ([name isEqualToString:@"wq_roots"]) return [self toolRoots];
    if ([name isEqualToString:@"wq_list_dir"]) return [self toolListDir:arguments];
    if ([name isEqualToString:@"wq_stat"]) return [self toolStat:arguments];
    if ([name isEqualToString:@"wq_read_file"]) return [self toolReadFile:arguments];
    if ([name isEqualToString:@"wq_read_plist"]) return [self toolReadPlist:arguments];
    if ([name isEqualToString:@"wq_list_apps"]) return [self toolListApps:arguments];
    if ([name isEqualToString:@"wq_search"]) return [self toolSearch:arguments];
    if ([name isEqualToString:@"wq_clean_caches"]) return [self toolCleanCaches:arguments];
    if ([name isEqualToString:@"wq_clean_all_caches"]) return [self toolCleanAllCaches];
    if ([name isEqualToString:@"wq_system_info"]) return [self toolSystemInfo];
    if ([name isEqualToString:@"wq_cache_estimate"]) return [self toolCacheEstimate:arguments];
    return WQMCPToolError([NSString stringWithFormat:@"Unknown tool: %@", name]);
}

- (NSDictionary *)toolStatus
{
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSMutableDictionary *server = [NSMutableDictionary dictionary];
    server[@"running"] = @(self.isRunning);
    server[@"port"] = @(self.port);
    server[@"endpoint"] = self.endpointURL;
    server[@"requests"] = @(self.requestCount);
    server[@"startedAt"] = self.startedAt ? WQMCPISOString(self.startedAt) : NSNull.null;
    server[@"keepAlive"] = @(wq_mcp_keepalive_enabled());
    server[@"keepAliveRemaining"] = @(WQMCPKeepAliveRemaining());
    out[@"server"] = server;

    WQAccessRoute route = wq_access_route();
    out[@"accessRoute"] = route == WQAccessRoutePreferHotdog ? @"hotd0g_preferred"
                        : route == WQAccessRouteWorseQueryOnly ? @"worse_query_only" : @"auto";
    out[@"worseQueryAvailable"] = @(wq_worse_query_available());
    out[@"worseQuerySupportedOS"] = @(wq_worse_query_supported_os());
    out[@"appGroup"] = wq_app_group() ?: @"";
    out[@"toolsCanClean"] = @(wq_shortcuts_may_change() && wq_deleting_allowed());
    out[@"toolCount"] = @(WQMCPToolList().count);
    return WQMCPToolText(out, NO);
}

- (NSDictionary *)toolRoots
{
    NSArray<NSDictionary *> *roots = @[
        @{@"id": @"containers", @"path": @"/private/var/mobile/Containers"},
        @{@"id": @"appData", @"path": @"/private/var/mobile/Containers/Data/Application"},
        @{@"id": @"appGroups", @"path": @"/private/var/mobile/Containers/Shared/AppGroup"},
        @{@"id": @"extensionData", @"path": @"/private/var/mobile/Containers/Data/PluginKitPlugin"},
        @{@"id": @"internalDaemons", @"path": @"/private/var/mobile/Containers/Data/InternalDaemon"},
        @{@"id": @"appBundles", @"path": @"/private/var/containers/Bundle/Application"},
        @{@"id": @"systemData", @"path": @"/private/var/containers/Data/System"},
        @{@"id": @"systemGroups", @"path": @"/private/var/containers/Shared/SystemGroup"},
        @{@"id": @"media", @"path": @"/private/var/mobile/Media"},
    ];
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:roots.count];
    for (NSDictionary *root in roots) {
        NSString *path = root[@"path"];
        struct stat st;
        BOOL exists = lstat(path.fileSystemRepresentation, &st) == 0;
        [out addObject:@{@"id": root[@"id"], @"path": path, @"exists": @(exists)}];
    }
    return WQMCPToolText(@{@"roots": out}, NO);
}

- (NSDictionary *)toolListDir:(NSDictionary *)arguments
{
    NSString *errorText = nil;
    NSString *path = WQMCPCanonicalPath(arguments[@"path"], &errorText);
    if (!path) return WQMCPToolError(errorText);
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0)
        return WQMCPToolError([NSString stringWithFormat:@"Cannot stat %@: %s", path, strerror(errno)]);
    if (!S_ISDIR(st.st_mode)) return WQMCPToolError(@"Path is not a directory");

    NSString *listError = nil;
    NSArray<NSString *> *names = wq_list(path, &listError);
    if (!names) return WQMCPToolError(listError.length ? listError : [NSString stringWithFormat:@"Cannot list folder: %s", strerror(errno)]);
    names = [names sortedArrayUsingSelector:@selector(localizedStandardCompare:)];

    NSInteger offset = WQMCPIntegerParam(arguments, @"offset", 0, 0, INT_MAX);
    NSInteger limit = WQMCPIntegerParam(arguments, @"limit", 200, 1, 1000);
    NSMutableArray<NSDictionary *> *entries = [NSMutableArray array];
    for (NSUInteger i = (NSUInteger)offset; i < names.count && entries.count < (NSUInteger)limit; i++) {
        NSString *name = names[i];
        NSString *full = [path stringByAppendingPathComponent:name];
        NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithDictionary:@{@"name": name, @"path": full}];
        struct stat entryStat;
        if (lstat(full.fileSystemRepresentation, &entryStat) == 0) {
            entry[@"isDir"] = @(S_ISDIR(entryStat.st_mode));
            entry[@"isRegular"] = @(S_ISREG(entryStat.st_mode));
            entry[@"isSymlink"] = @(S_ISLNK(entryStat.st_mode));
            entry[@"size"] = @((long long)entryStat.st_size);
            entry[@"modified"] = WQMCPISOString([NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)entryStat.st_mtimespec.tv_sec]);
            entry[@"readable"] = @(wq_stat_readable(&entryStat));
        }
        [entries addObject:entry];
    }
    return WQMCPToolText(@{@"path": path, @"total": @(names.count), @"offset": @(offset), @"limit": @(limit), @"entries": entries}, NO);
}

- (NSDictionary *)toolStat:(NSDictionary *)arguments
{
    NSString *errorText = nil;
    NSString *path = WQMCPCanonicalPath(arguments[@"path"], &errorText);
    if (!path) return WQMCPToolError(errorText);
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR)
            return WQMCPToolText(@{@"path": path, @"exists": @NO}, NO);
        return WQMCPToolError([NSString stringWithFormat:@"Cannot stat %@: %s", path, strerror(errno)]);
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"path"] = path;
    out[@"exists"] = @YES;
    out[@"isDir"] = @(S_ISDIR(st.st_mode));
    out[@"isRegular"] = @(S_ISREG(st.st_mode));
    out[@"isSymlink"] = @(S_ISLNK(st.st_mode));
    out[@"size"] = @((long long)st.st_size);
    out[@"allocatedSize"] = @(wq_allocated_size(&st));
    out[@"mode"] = [NSString stringWithFormat:@"%04o", (unsigned)(st.st_mode & 07777)];
    out[@"uid"] = @((long)st.st_uid);
    out[@"gid"] = @((long)st.st_gid);
    out[@"modified"] = WQMCPISOString([NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)st.st_mtimespec.tv_sec]);
    out[@"changed"] = WQMCPISOString([NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)st.st_ctimespec.tv_sec]);
    out[@"readable"] = @(wq_stat_readable(&st));
    if (S_ISLNK(st.st_mode)) {
        struct stat target;
        if (stat(path.fileSystemRepresentation, &target) == 0) {
            out[@"linkTarget"] = @{@"isDir": @(S_ISDIR(target.st_mode)), @"isRegular": @(S_ISREG(target.st_mode)),
                                   @"size": @((long long)target.st_size)};
        }
    }
    return WQMCPToolText(out, NO);
}

- (NSDictionary *)toolReadFile:(NSDictionary *)arguments
{
    NSString *errorText = nil;
    NSString *path = WQMCPCanonicalPath(arguments[@"path"], &errorText);
    if (!path) return WQMCPToolError(errorText);
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0)
        return WQMCPToolError([NSString stringWithFormat:@"Cannot stat %@: %s", path, strerror(errno)]);
    if (!S_ISREG(st.st_mode)) return WQMCPToolError(@"Path is not a regular file");

    unsigned long long size = (unsigned long long)st.st_size;
    NSInteger offsetParam = WQMCPIntegerParam(arguments, @"offset", 0, 0, INT_MAX);
    NSInteger maxBytesParam = WQMCPIntegerParam(arguments, @"maxBytes", 65536, 1, 1048576);
    unsigned long long offset = (unsigned long long)offsetParam;
    if (offset > size) offset = size;
    unsigned long long remaining = size - offset;
    NSUInteger length = (NSUInteger)MIN((unsigned long long)maxBytesParam, remaining);

    NSString *encoding = [arguments[@"encoding"] isKindOfClass:NSString.class] ? arguments[@"encoding"] : @"auto";
    if (![@[@"auto", @"utf8", @"base64"] containsObject:encoding]) encoding = @"auto";

    NSString *readError = nil;
    NSData *data = length ? wq_read_range(path, offset, length, &readError) : [NSData data];
    if (!data) return WQMCPToolError(readError.length ? readError : @"Cannot read file");

    NSString *resolvedEncoding = encoding;
    NSString *text = nil;
    if ([encoding isEqualToString:@"base64"]) {
        resolvedEncoding = @"base64";
        text = [data base64EncodedStringWithOptions:0];
    } else {
        BOOL looksBinary = NO;
        const uint8_t *bytes = data.bytes;
        for (NSUInteger i = 0; i < data.length; i++) {
            uint8_t byte = bytes[i];
            if (byte == 0 || (byte < 0x09) || (byte > 0x0d && byte < 0x20 && byte != 0x1b)) { looksBinary = YES; break; }
        }
        NSString *utf8 = looksBinary ? nil : [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (utf8) {
            resolvedEncoding = @"utf8";
            text = utf8;
        } else if ([encoding isEqualToString:@"auto"]) {
            resolvedEncoding = @"base64";
            text = [data base64EncodedStringWithOptions:0];
        } else {
            return WQMCPToolError(@"File contents are not valid UTF-8; use encoding=base64");
        }
    }

    return WQMCPToolText(@{@"path": path, @"size": @(size), @"offset": @(offset), @"bytesRead": @(data.length),
                           @"eof": @(offset + data.length >= size), @"encoding": resolvedEncoding, @"data": text ?: @""}, NO);
}

- (NSDictionary *)toolReadPlist:(NSDictionary *)arguments
{
    NSString *errorText = nil;
    NSString *path = WQMCPCanonicalPath(arguments[@"path"], &errorText);
    if (!path) return WQMCPToolError(errorText);
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0)
        return WQMCPToolError([NSString stringWithFormat:@"Cannot stat %@: %s", path, strerror(errno)]);
    if (!S_ISREG(st.st_mode)) return WQMCPToolError(@"Path is not a regular file");

    NSString *readError = nil;
    NSData *data = wq_read(path, 8 * 1024 * 1024, &readError);
    if (!data) return WQMCPToolError(readError.length ? readError : @"Cannot read file");
    NSPropertyListFormat format = NSPropertyListXMLFormat_v1_0;
    NSError *plistError = nil;
    id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:&format error:&plistError];
    if (!plist) return WQMCPToolError(plistError.localizedDescription ?: @"Not a valid property list");
    NSString *formatName = format == NSPropertyListBinaryFormat_v1_0 ? @"binary"
                         : format == NSPropertyListXMLFormat_v1_0 ? @"xml" : @"openstep";
    return WQMCPToolText(@{@"path": path, @"format": formatName, @"plist": WQMCPJSONSafe(plist) ?: NSNull.null}, NO);
}

- (NSDictionary *)toolListApps:(NSDictionary *)arguments
{
    NSString *kind = [arguments[@"kind"] isKindOfClass:NSString.class] ? arguments[@"kind"] : @"data";
    if (![@[@"data", @"bundle", @"appgroup", @"all"] containsObject:kind])
        return WQMCPToolError(@"kind must be data, bundle, appgroup or all");
    NSInteger offset = WQMCPIntegerParam(arguments, @"offset", 0, 0, INT_MAX);
    NSInteger limit = WQMCPIntegerParam(arguments, @"limit", 200, 1, 1000);

    NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
    if ([kind isEqualToString:@"data"] || [kind isEqualToString:@"all"]) {
        NSArray<NSString *> *containers = wq_ls_container_paths(nil);
        for (NSString *container in containers) {
            NSString *bundleID = wq_bundle_id_for_container(container);
            NSString *name = bundleID ? wq_display_name(bundleID) : nil;
            [items addObject:@{@"kind": @"data", @"path": container,
                               @"bundleId": bundleID ?: NSNull.null, @"name": name ?: NSNull.null}];
        }
    }
    if ([kind isEqualToString:@"bundle"] || [kind isEqualToString:@"all"]) {
        for (NSString *container in wq_ls_bundle_containers()) {
            NSString *bundleID = wq_bundle_id_for_container(container);
            NSString *name = bundleID ? wq_display_name(bundleID) : nil;
            [items addObject:@{@"kind": @"bundle", @"path": container,
                               @"bundleId": bundleID ?: NSNull.null, @"name": name ?: NSNull.null}];
        }
    }
    if ([kind isEqualToString:@"appgroup"] || [kind isEqualToString:@"all"]) {
        NSDictionary<NSString *, NSString *> *groups = wq_ls_group_folders();
        for (NSString *folder in groups) {
            struct stat folderStat;
            BOOL exists = lstat(folder.fileSystemRepresentation, &folderStat) == 0;
            [items addObject:@{@"kind": @"appgroup", @"path": folder, @"groupID": groups[folder] ?: NSNull.null,
                               @"exists": @(exists)}];
        }
    }

    NSMutableArray<NSDictionary *> *page = [NSMutableArray array];
    for (NSUInteger i = (NSUInteger)offset; i < items.count && page.count < (NSUInteger)limit; i++)
        [page addObject:items[i]];
    return WQMCPToolText(@{@"kind": kind, @"total": @(items.count), @"offset": @(offset), @"items": page}, NO);
}

- (NSDictionary *)toolSearch:(NSDictionary *)arguments
{
    NSString *errorText = nil;
    NSString *path = WQMCPCanonicalPath(arguments[@"path"], &errorText);
    if (!path) return WQMCPToolError(errorText);
    NSString *query = [arguments[@"query"] isKindOfClass:NSString.class] ? arguments[@"query"] : nil;
    if (!query.length) return WQMCPToolError(@"Missing required string parameter: query");

    NSInteger maxDepth = WQMCPIntegerParam(arguments, @"maxDepth", 4, 0, 8);
    NSInteger limit = WQMCPIntegerParam(arguments, @"limit", 100, 1, 500);
    BOOL includeFiles = WQMCPBoolParam(arguments, @"includeFiles", YES);
    BOOL includeDirs = WQMCPBoolParam(arguments, @"includeDirs", YES);

    NSMutableArray<NSDictionary *> *results = [NSMutableArray array];
    NSMutableArray<NSArray *> *stack = [NSMutableArray arrayWithObject:@[path, @0]];
    NSUInteger visited = 0;
    const NSUInteger maxVisited = 50000;
    BOOL truncated = NO;
    while (stack.count && results.count < (NSUInteger)limit) {
        NSArray *item = stack.lastObject;
        [stack removeLastObject];
        NSString *dir = item[0];
        NSInteger depth = [(NSNumber *)item[1] integerValue];
        if (depth > maxDepth) continue;
        if (++visited > maxVisited) { truncated = YES; break; }
        NSString *listError = nil;
        NSArray<NSString *> *names = wq_list(dir, &listError);
        if (!names) continue;
        for (NSString *name in names) {
            if (results.count >= (NSUInteger)limit) { truncated = YES; break; }
            NSString *full = [dir stringByAppendingPathComponent:name];
            struct stat entryStat;
            if (lstat(full.fileSystemRepresentation, &entryStat) != 0) continue;
            BOOL isDir = S_ISDIR(entryStat.st_mode);
            BOOL isLink = S_ISLNK(entryStat.st_mode);
            BOOL wanted = isDir ? includeDirs : includeFiles;
            if (wanted && [name rangeOfString:query options:NSCaseInsensitiveSearch].location != NSNotFound) {
                [results addObject:@{@"name": name, @"path": full, @"isDir": @(isDir),
                                     @"size": @((long long)entryStat.st_size)}];
            }
            if (isDir && !isLink && depth < maxDepth) [stack addObject:@[full, @(depth + 1)]];
        }
    }
    return WQMCPToolText(@{@"path": path, @"query": query, @"count": @(results.count),
                           @"truncated": @(truncated), @"results": results}, NO);
}

- (NSDictionary *)toolCleanCaches:(NSDictionary *)arguments
{
    NSString *bundleID = [arguments[@"bundleId"] isKindOfClass:NSString.class] ? arguments[@"bundleId"] : nil;
    if (!bundleID.length) return WQMCPToolError(@"Missing required string parameter: bundleId");
    WQShortcutResult *result = wq_shortcut_clean_caches(bundleID);
    if (!result.ok) return WQMCPToolError(result.message ?: @"Cleaning failed");
    return WQMCPToolText(@{@"bundleId": bundleID, @"bytesFreed": @(result.bytes), @"container": result.path ?: @""}, NO);
}

- (NSDictionary *)toolCleanAllCaches
{
    WQShortcutResult *result = wq_shortcut_clean_all_caches();
    if (!result.ok) return WQMCPToolError(result.message ?: @"Cleaning failed");
    return WQMCPToolText(@{@"bytesFreed": @(result.bytes)}, NO);
}

static unsigned long long WQMCPMeasureFolder(NSString *rootPath, NSUInteger *visited, NSUInteger maxVisited, BOOL *truncated)
{
    struct stat st;
    if (lstat(rootPath.fileSystemRepresentation, &st) != 0) {
        if (!wq_grant(rootPath) || lstat(rootPath.fileSystemRepresentation, &st) != 0) return 0;
    }
    if (!S_ISDIR(st.st_mode)) return 0;
    unsigned long long total = 0;
    NSMutableArray<NSString *> *stack = [NSMutableArray arrayWithObject:rootPath];
    while (stack.count) {
        NSString *dir = stack.lastObject;
        [stack removeLastObject];
        if (*visited >= maxVisited) { if (truncated) *truncated = YES; break; }
        NSString *listErr = nil;
        NSArray<NSString *> *names = wq_list(dir, &listErr);
        if (!names) continue;
        for (NSString *name in names) {
            if (++(*visited) > maxVisited) { if (truncated) *truncated = YES; break; }
            NSString *full = [dir stringByAppendingPathComponent:name];
            struct stat entryStat;
            if (lstat(full.fileSystemRepresentation, &entryStat) != 0) continue;
            if (S_ISLNK(entryStat.st_mode)) continue;
            if (S_ISDIR(entryStat.st_mode)) {
                [stack addObject:full];
            } else if (S_ISREG(entryStat.st_mode)) {
                total += wq_allocated_size(&entryStat);
            }
        }
    }
    return total;
}

- (NSDictionary *)toolSystemInfo
{
    unsigned long long totalRam = NSProcessInfo.processInfo.physicalMemory;
    unsigned long long activeBytes = 0, wiredBytes = 0, compressedBytes = 0, inactiveBytes = 0, freeBytes = 0;
    unsigned long long usedRam = 0, availableRam = 0;
    BOOL vmOk = NO;
    vm_statistics64_data_t vmstat;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vmstat, &count) == KERN_SUCCESS) {
        unsigned long long pageSize = (unsigned long long)vm_kernel_page_size;
        activeBytes = (unsigned long long)vmstat.active_count * pageSize;
        wiredBytes = (unsigned long long)vmstat.wire_count * pageSize;
        compressedBytes = (unsigned long long)vmstat.compressor_page_count * pageSize;
        inactiveBytes = (unsigned long long)vmstat.inactive_count * pageSize;
        freeBytes = (unsigned long long)vmstat.free_count * pageSize;
        usedRam = activeBytes + wiredBytes + compressedBytes;
        if (usedRam > totalRam) usedRam = totalRam;
        availableRam = totalRam > usedRam ? (totalRam - usedRam) : 0;
        vmOk = YES;
    }
    double ramPct = (totalRam > 0 && vmOk) ? ((double)usedRam * 100.0 / (double)totalRam) : 0.0;

    unsigned long long diskTotal = 0, diskAvailable = 0, diskUsed = 0;
    NSURL *homeURL = [NSURL fileURLWithPath:NSHomeDirectory()];
    NSDictionary<NSURLResourceKey, id> *vals = [homeURL resourceValuesForKeys:@[
        NSURLVolumeTotalCapacityKey,
        NSURLVolumeAvailableCapacityForImportantUsageKey,
        NSURLVolumeAvailableCapacityKey
    ] error:nil];
    NSNumber *totalNum = vals[NSURLVolumeTotalCapacityKey];
    NSNumber *impNum = vals[NSURLVolumeAvailableCapacityForImportantUsageKey];
    NSNumber *availNum = vals[NSURLVolumeAvailableCapacityKey];
    if (totalNum) diskTotal = totalNum.unsignedLongLongValue;
    if (impNum && impNum.longLongValue > 0) diskAvailable = (unsigned long long)impNum.longLongValue;
    else if (availNum && availNum.longLongValue > 0) diskAvailable = (unsigned long long)availNum.longLongValue;
    diskUsed = diskTotal > diskAvailable ? (diskTotal - diskAvailable) : 0;
    double diskPct = diskTotal > 0 ? ((double)diskUsed * 100.0 / (double)diskTotal) : 0.0;

    return WQMCPToolText(@{
        @"ram": @{
            @"ok": @(vmOk),
            @"totalBytes": @(totalRam),
            @"usedBytes": @(usedRam),
            @"availableBytes": @(availableRam),
            @"activeBytes": @(activeBytes),
            @"wiredBytes": @(wiredBytes),
            @"compressedBytes": @(compressedBytes),
            @"inactiveBytes": @(inactiveBytes),
            @"freeBytes": @(freeBytes),
            @"usedPercent": @(round(ramPct * 10.0) / 10.0)
        },
        @"disk": @{
            @"totalBytes": @(diskTotal),
            @"usedBytes": @(diskUsed),
            @"availableBytes": @(diskAvailable),
            @"usedPercent": @(round(diskPct * 10.0) / 10.0)
        }
    }, NO);
}

- (NSDictionary *)toolCacheEstimate:(NSDictionary *)arguments
{
    NSInteger maxApps = WQMCPIntegerParam(arguments, @"maxApps", 5, 1, 20);
    NSString *home = [NSHomeDirectory() stringByResolvingSymlinksInPath];
    NSString *ownID = NSBundle.mainBundle.bundleIdentifier ?: @"";
    NSArray<NSString *> *roots = @[
        @"/private/var/mobile/Containers/Data/Application",
        @"/private/var/mobile/Containers/Data/PluginKitPlugin"
    ];
    unsigned long long totalBytes = 0;
    NSUInteger scanned = 0, withCache = 0, visited = 0;
    const NSUInteger maxVisited = 60000;
    BOOL truncated = NO;
    NSMutableArray<NSDictionary *> *perApp = [NSMutableArray array];

    for (NSString *root in roots) {
        NSString *err = nil;
        NSArray<NSString *> *names = wq_list(root, &err);
        if (!names) continue;
        for (NSString *name in names) {
            if (visited >= maxVisited) { truncated = YES; break; }
            @autoreleasepool {
                NSString *container = [root stringByAppendingPathComponent:name];
                if ([[container stringByResolvingSymlinksInPath] isEqualToString:home]) continue;
                NSString *bundleID = wq_bundle_id_for_container(container);
                if (bundleID.length && ([bundleID isEqualToString:ownID] || wq_app_excluded(bundleID))) continue;
                scanned++;
                unsigned long long appBytes = 0;
                for (NSString *rel in @[@"Library/Caches", @"tmp"]) {
                    NSString *sub = [container stringByAppendingPathComponent:rel];
                    appBytes += WQMCPMeasureFolder(sub, &visited, maxVisited, &truncated);
                }
                if (appBytes > 0) {
                    totalBytes += appBytes;
                    withCache++;
                    NSString *display = bundleID.length ? (wq_display_name(bundleID) ?: bundleID) : name;
                    [perApp addObject:@{
                        @"name": display,
                        @"bundleId": bundleID ?: @"",
                        @"bytes": @(appBytes)
                    }];
                }
            }
        }
        if (truncated) break;
    }

    [perApp sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        unsigned long long ba = [a[@"bytes"] unsignedLongLongValue];
        unsigned long long bb = [b[@"bytes"] unsignedLongLongValue];
        if (ba > bb) return NSOrderedAscending;
        if (ba < bb) return NSOrderedDescending;
        return NSOrderedSame;
    }];
    NSArray<NSDictionary *> *top = perApp.count > (NSUInteger)maxApps
        ? [perApp subarrayWithRange:NSMakeRange(0, (NSUInteger)maxApps)] : perApp;

    return WQMCPToolText(@{
        @"estimatedBytes": @(totalBytes),
        @"appCount": @(withCache),
        @"scannedContainers": @(scanned),
        @"truncated": @(truncated),
        @"topApps": top
    }, NO);
}

#pragma mark Background keep-alive (silent audio)

/// The silent-audio keep-alive stops automatically after this many seconds so
/// WQ Files does not stay alive in the background forever. Reopening the app
/// starts a new window.
static NSTimeInterval const kWQMCPKeepAliveWindow = 600;

static NSInteger WQMCPKeepAliveRemaining(void);

static NSData *WQMCPMakeSilentWAV(void)
{
    const uint32_t sampleRate = 8000, channels = 1, bits = 16;
    const uint32_t dataSize = sampleRate * channels * bits / 8;
    NSMutableData *data = [NSMutableData dataWithCapacity:44 + dataSize];
    [data appendBytes:"RIFF" length:4];
    uint32_t riffSize = 36 + dataSize;
    [data appendBytes:&riffSize length:4];
    [data appendBytes:"WAVE" length:4];
    [data appendBytes:"fmt " length:4];
    uint32_t fmtSize = 16;
    [data appendBytes:&fmtSize length:4];
    uint16_t audioFormat = 1;
    [data appendBytes:&audioFormat length:2];
    uint16_t channelCount = (uint16_t)channels;
    [data appendBytes:&channelCount length:2];
    uint32_t rate = sampleRate;
    [data appendBytes:&rate length:4];
    uint32_t byteRate = sampleRate * channels * bits / 8;
    [data appendBytes:&byteRate length:4];
    uint16_t blockAlign = (uint16_t)(channels * bits / 8);
    [data appendBytes:&blockAlign length:2];
    uint16_t sampleBits = (uint16_t)bits;
    [data appendBytes:&sampleBits length:2];
    [data appendBytes:"data" length:4];
    [data appendBytes:&dataSize length:4];
    [data increaseLengthBy:dataSize];   // zeroes: silence
    return data;
}

- (void)startKeepAlive
{
    @synchronized (self) {
        if (_keepAlivePlayer || _keepAliveExpired) return;
        NSError *error = nil;
        AVAudioSession *session = AVAudioSession.sharedInstance;
        [session setCategory:AVAudioSessionCategoryPlayback mode:AVAudioSessionModeDefault
                     options:AVAudioSessionCategoryOptionMixWithOthers error:&error];
        [session setActive:YES error:&error];
        AVAudioPlayer *player = [[AVAudioPlayer alloc] initWithData:WQMCPMakeSilentWAV() error:&error];
        if (!player) {
            [self appendLog:[NSString stringWithFormat:@"keep-alive audio unavailable: %@", error.localizedDescription ?: @"unknown"]];
            return;
        }
        player.numberOfLoops = -1;
        if (![player prepareToPlay] || ![player play]) {
            [self appendLog:@"keep-alive audio could not start"];
            return;
        }
        _keepAlivePlayer = player;
        if (_keepAliveDeadline <= 0) {
            _keepAliveDeadline = NSDate.date.timeIntervalSince1970 + kWQMCPKeepAliveWindow;
        }
        if (!_keepAliveTimer) {
            __weak typeof(self) weakSelf = self;
            NSTimer *timer = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *__unused t) {
                [weakSelf keepAliveTick];
            }];
            [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
            _keepAliveTimer = timer;
        }
        [self appendLog:@"background keep-alive started"];
    }
}

- (void)stopKeepAlive
{
    AVAudioPlayer *player = nil;
    NSTimer *timer = nil;
    @synchronized (self) {
        player = _keepAlivePlayer;
        _keepAlivePlayer = nil;
        timer = _keepAliveTimer;
        _keepAliveTimer = nil;
    }
    [timer invalidate];
    if (!player) return;
    [player stop];
    NSError *error = nil;
    [AVAudioSession.sharedInstance setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:&error];
    [self appendLog:@"background keep-alive stopped"];
}

- (void)resetKeepAliveWindow
{
    NSTimeInterval deadline = NSDate.date.timeIntervalSince1970 + kWQMCPKeepAliveWindow;
    @synchronized (self) {
        _keepAliveExpired = NO;
        _keepAliveDeadline = deadline;
    }
}

- (void)keepAliveTick
{
    NSTimeInterval deadline = 0;
    @synchronized (self) { deadline = _keepAliveDeadline; }
    if (deadline <= 0) return;
    if (NSDate.date.timeIntervalSince1970 < deadline) return;
    @synchronized (self) {
        _keepAliveExpired = YES;
        _keepAliveDeadline = 0;
    }
    [self appendLog:@"keep-alive window elapsed; stopping background audio"];
    [self stopKeepAlive];
}

- (NSInteger)keepAliveRemainingSeconds
{
    NSTimeInterval deadline = 0;
    @synchronized (self) {
        if (_keepAliveExpired || !_keepAlivePlayer) return -1;
        deadline = _keepAliveDeadline;
    }
    if (deadline <= 0) return -1;
    NSInteger left = (NSInteger)(deadline - NSDate.date.timeIntervalSince1970);
    return left > 0 ? left : 0;
}

- (void)applyKeepAlivePreference
{
    if (self.isRunning && wq_mcp_keepalive_enabled()) {
        [self resetKeepAliveWindow];
        dispatch_async(dispatch_get_main_queue(), ^{ [self startKeepAlive]; });
    } else {
        [self stopKeepAlive];
    }
}

- (void)audioSessionInterrupted:(NSNotification *)note
{
    if (!self.isRunning || !wq_mcp_keepalive_enabled()) return;
    NSNumber *type = note.userInfo[AVAudioSessionInterruptionTypeKey];
    if (type.integerValue != AVAudioSessionInterruptionTypeEnded) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSError *error = nil;
        [AVAudioSession.sharedInstance setActive:YES error:&error];
        AVAudioPlayer *player = nil;
        @synchronized (self) { player = self->_keepAlivePlayer; }
        if (player && !player.isPlaying) [player play];
    });
}

- (void)applicationDidEnterBackground:(NSNotification *)__unused note
{
    if (!self.isRunning || !wq_mcp_keepalive_enabled()) return;
    dispatch_async(dispatch_get_main_queue(), ^{ [self startKeepAlive]; });
}

- (void)applicationDidBecomeActive:(NSNotification *)__unused note
{
    if (!self.isRunning || !wq_mcp_keepalive_enabled()) return;
    [self resetKeepAliveWindow];
    dispatch_async(dispatch_get_main_queue(), ^{ [self startKeepAlive]; });
}

@end

static NSInteger WQMCPKeepAliveRemaining(void)
{
    return [WQMCPServer.sharedServer keepAliveRemainingSeconds];
}

void wq_mcp_set_keepalive_enabled(BOOL enabled)
{
    [NSUserDefaults.standardUserDefaults setBool:enabled forKey:kWQMCPKeepAlivePref];
    [WQMCPServer.sharedServer applyKeepAlivePreference];
}

NSString *wq_mcp_status_summary(void)
{
    WQMCPServer *server = WQMCPServer.sharedServer;
    if (server.isRunning) return WQLocalizedFormat(@"Running on port %u", (unsigned)server.port);
    return WQLocalized(@"Off");
}

void wq_mcp_autostart_if_needed(void)
{
    if (!wq_mcp_autostart_enabled()) return;
    wq_mcp_token();
    NSString *error = nil;
    if (![WQMCPServer.sharedServer start:&error]) {
        wq_log(@"mcp: auto-start failed: %@", error ?: @"unknown");
        return;
    }
    wq_log(@"mcp: auto-started on port %u", (unsigned)WQMCPServer.sharedServer.port);
}

#pragma mark - Settings screen

@interface WQMCPViewController : UITableViewController {
    NSTimer *_refreshTimer;
}
@end

@implementation WQMCPViewController

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) self.title = WQLocalizedNullable(@"MCP Server");
    return self;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.tableView.allowsSelectionDuringEditing = NO;
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self.tableView reloadData];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    __weak typeof(self) weakSelf = self;
    _refreshTimer = [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *__unused timer) {
        [weakSelf.tableView reloadData];
    }];
}

- (void)viewDidDisappear:(BOOL)animated
{
    [super viewDidDisappear:animated];
    [_refreshTimer invalidate];
    _refreshTimer = nil;
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 4; }

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    if (section == 0) return 4;   // Run Server, Status, Endpoint, Port
    if (section == 1) return 3;   // Bearer Token, Copy Token, Regenerate Token
    if (section == 2) return 1;   // Keep Running in Background
    NSUInteger count = WQMCPServer.sharedServer.recentLogs.count;
    return count ? (NSInteger)MIN(count, (NSUInteger)20) : 1;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
    if (section == 0) return WQLocalizedNullable(@"Server");
    if (section == 1) return WQLocalizedNullable(@"Authentication");
    if (section == 3) return WQLocalizedNullable(@"Recent Requests");
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
    if (section == 0)
        return WQLocalized(@"The MCP server is read-only and listens on 127.0.0.1 only. It uses WQ Files' file access (worse_query or hotd0g).");
    if (section == 1)
        return WQLocalized(@"Every request needs this Bearer token. Keep it secret.");
    if (section == 2)
        return WQLocalized(@"Keep Running in Background plays silence through the audio session so iOS does not suspend WQ Files when you switch to another app. It stops on its own 10 minutes after WQ Files was last opened, so the app does not stay alive forever; open WQ Files again for a new 10-minute window.");
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"wqmcp"]
        ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:@"wqmcp"];
    cell.accessoryView = nil;
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    UIListContentConfiguration *c = cell.defaultContentConfiguration;
    WQMCPServer *server = WQMCPServer.sharedServer;

    if (indexPath.section == 0 && indexPath.row == 0) {
        c.text = WQLocalized(@"Run Server");
        c.image = [UIImage systemImageNamed:@"play.circle"];
        UISwitch *toggle = [UISwitch new];
        toggle.on = server.isRunning;
        __weak typeof(self) weakSelf = self;
        [toggle addAction:[UIAction actionWithHandler:^(UIAction *action) {
            BOOL on = ((UISwitch *)action.sender).isOn;
            wq_mcp_set_autostart_enabled(on);
            if (on) {
                wq_mcp_token();
                NSString *error = nil;
                if (![server start:&error]) {
                    wq_mcp_set_autostart_enabled(NO);
                    ((UISwitch *)action.sender).on = NO;
                    wq_alert(weakSelf, @"MCP Server", WQVerbatim(error ?: @"Could not start the server"));
                }
            } else {
                [server stop];
            }
            [weakSelf.tableView reloadData];
        }] forControlEvents:UIControlEventValueChanged];
        cell.contentConfiguration = c;
        cell.accessoryView = toggle;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    if (indexPath.section == 0 && indexPath.row == 1) {
        c.text = WQLocalized(@"Status");
        c.image = [UIImage systemImageNamed:@"waveform.path.ecg"];
        c.secondaryText = server.isRunning ? WQLocalizedFormat(@"Running on port %u", (unsigned)server.port)
                                           : WQLocalized(@"Off");
        cell.contentConfiguration = c;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    if (indexPath.section == 0 && indexPath.row == 2) {
        c.text = WQLocalized(@"Endpoint");
        c.image = [UIImage systemImageNamed:@"link"];
        c.secondaryText = server.endpointURL;
        cell.contentConfiguration = c;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        return cell;
    }
    if (indexPath.section == 0 && indexPath.row == 3) {
        c.text = WQLocalized(@"Port");
        c.image = [UIImage systemImageNamed:@"number"];
        c.secondaryText = [NSString stringWithFormat:@"%u", (unsigned)wq_mcp_port()];
        cell.contentConfiguration = c;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        return cell;
    }
    if (indexPath.section == 1 && indexPath.row == 0) {
        c.text = WQLocalized(@"Bearer Token");
        c.image = [UIImage systemImageNamed:@"key"];
        c.secondaryText = wq_mcp_token();
        cell.contentConfiguration = c;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        return cell;
    }
    if (indexPath.section == 1 && indexPath.row == 1) {
        c.text = WQLocalized(@"Copy Token");
        c.image = [UIImage systemImageNamed:@"doc.on.doc"];
        cell.contentConfiguration = c;
        return cell;
    }
    if (indexPath.section == 1 && indexPath.row == 2) {
        c.text = WQLocalized(@"Regenerate Token");
        c.image = [UIImage systemImageNamed:@"arrow.clockwise"];
        c.textProperties.color = UIColor.systemRedColor;
        cell.contentConfiguration = c;
        return cell;
    }
    if (indexPath.section == 2) {
        c.text = WQLocalized(@"Keep Running in Background");
        c.image = [UIImage systemImageNamed:@"iphone.badge.play"];
        UISwitch *toggle = [UISwitch new];
        toggle.on = wq_mcp_keepalive_enabled();
        [toggle addAction:[UIAction actionWithHandler:^(UIAction *action) {
            wq_mcp_set_keepalive_enabled(((UISwitch *)action.sender).isOn);
        }] forControlEvents:UIControlEventValueChanged];
        cell.contentConfiguration = c;
        cell.accessoryView = toggle;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }

    // Recent requests.
    NSArray<NSString *> *logs = server.recentLogs;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    if (!logs.count) {
        c.text = WQLocalized(@"No requests yet.");
        c.textProperties.color = UIColor.secondaryLabelColor;
        cell.contentConfiguration = c;
        return cell;
    }
    NSString *line = logs[(NSUInteger)indexPath.row];
    UIListContentConfiguration *v = [UIListContentConfiguration subtitleCellConfiguration];
    v.text = WQVerbatim(line);
    v.textProperties.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    v.textProperties.numberOfLines = 0;
    v.textProperties.color = UIColor.secondaryLabelColor;
    cell.contentConfiguration = v;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    WQMCPServer *server = WQMCPServer.sharedServer;
    __weak typeof(self) weakSelf = self;
    if (indexPath.section == 0 && indexPath.row == 2) {
        UIPasteboard.generalPasteboard.string = server.endpointURL;
        wq_alert(self, @"Copied", WQVerbatim(server.endpointURL));
        return;
    }
    if (indexPath.section == 0 && indexPath.row == 3) {
        [self editPort];
        return;
    }
    if (indexPath.section == 1 && indexPath.row == 0) {
        NSString *token = wq_mcp_token();
        UIPasteboard.generalPasteboard.string = token;
        wq_alert(self, @"Copied", WQVerbatim(token));
        return;
    }
    if (indexPath.section == 1 && indexPath.row == 1) {
        NSString *token = wq_mcp_token();
        UIPasteboard.generalPasteboard.string = token;
        wq_alert(self, @"Copied", WQVerbatim(token));
        return;
    }
    if (indexPath.section == 1 && indexPath.row == 2) {
        UIAlertController *alert = wq_alert_controller(@"Regenerate Token?", @"Existing clients will need the new token.", UIAlertControllerStyleAlert);
        [alert addAction:wq_alert_action(@"Cancel", UIAlertActionStyleCancel, nil)];
        [alert addAction:wq_alert_action(@"Regenerate", UIAlertActionStyleDestructive, ^(UIAlertAction *__unused action) {
            wq_mcp_regenerate_token();
            [weakSelf.tableView reloadData];
        })];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
}

- (void)editPort
{
    UIAlertController *alert = wq_alert_controller(@"Port", @"The server listens on 127.0.0.1 at this port (1024-65535).", UIAlertControllerStyleAlert);
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.text = [NSString stringWithFormat:@"%u", (unsigned)wq_mcp_port()];
        field.keyboardType = UIKeyboardTypeNumberPad;
        field.clearButtonMode = UITextFieldViewModeAlways;
    }];
    [alert addAction:wq_alert_action(@"Cancel", UIAlertActionStyleCancel, nil)];
    __weak typeof(self) weakSelf = self;
    [alert addAction:wq_alert_action(@"Save", UIAlertActionStyleDefault, ^(UIAlertAction *__unused action) {
        UITextField *field = alert.textFields.firstObject;
        NSInteger value = field.text.integerValue;
        if (value < 1024 || value > 65535) {
            wq_alert(weakSelf, @"Port", @"Enter a port between 1024 and 65535.");
            return;
        }
        if ((uint16_t)value == wq_mcp_port()) return;
        WQMCPServer *server = WQMCPServer.sharedServer;
        BOOL wasRunning = server.isRunning;
        if (wasRunning) [server stop];
        wq_mcp_set_port((uint16_t)value);
        if (wasRunning) {
            NSString *error = nil;
            if (![server start:&error]) wq_alert(weakSelf, @"MCP Server", WQVerbatim(error ?: @"Could not start the server"));
        }
        [weakSelf.tableView reloadData];
    })];
    [self presentViewController:alert animated:YES completion:nil];
}

@end

UIViewController *wq_mcp_settings_controller(void)
{
    return [WQMCPViewController new];
}
