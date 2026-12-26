//
//  WQMCPServer.h
//  WQ Files
//
//  Local read-only Model Context Protocol (MCP) HTTP server bound to 127.0.0.1,
//  with Bearer token authentication and optional silent-audio background
//  keep-alive for single-iPhone usage.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// Shared singleton managing the local read-only MCP HTTP server.
@interface WQMCPServer : NSObject

+ (instancetype)sharedServer;

@property (nonatomic, readonly, getter=isRunning) BOOL running;
@property (nonatomic, readonly) uint16_t port;
@property (nonatomic, readonly) NSString *endpointURL;
@property (nonatomic, readonly) NSUInteger requestCount;
@property (nonatomic, readonly, nullable) NSDate *startedAt;
@property (nonatomic, readonly) NSArray<NSString *> *recentLogs;

- (BOOL)start:(NSString *_Nullable *_Nullable)errorText;
- (void)stop;

@end

// Settings & persistence helpers.
uint16_t wq_mcp_port(void);
void wq_mcp_set_port(uint16_t port);

BOOL wq_mcp_autostart_enabled(void);
void wq_mcp_set_autostart_enabled(BOOL enabled);

BOOL wq_mcp_keepalive_enabled(void);
void wq_mcp_set_keepalive_enabled(BOOL enabled);

// Returns the persistent Bearer token (auto-generates one on first access).
NSString *wq_mcp_token(void);
// Generates and persists a fresh random Bearer token.
NSString *wq_mcp_regenerate_token(void);

// Summary string for Settings rows ("Running :9271" or "Off").
NSString *wq_mcp_status_summary(void);

// Starts the MCP server on launch if the user enabled auto-start.
void wq_mcp_autostart_if_needed(void);

// Settings screen for configuring and monitoring the local MCP server.
UIViewController *wq_mcp_settings_controller(void);

NS_ASSUME_NONNULL_END
