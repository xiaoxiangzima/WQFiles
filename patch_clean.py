import pathlib, sys

p = pathlib.Path('WQMCPServer.m')
s = p.read_text(encoding='utf-8')

def rep(old, new, label):
    global s
    if old not in s:
        sys.exit('anchor not found: ' + label)
    s = s.replace(old, new, 1)

rep('#import "WQUI.h"\n', '#import "WQUI.h"\n#import "WQShortcuts.h"\n', 'import')

rep('''                  @[@"path", @"query"]),
    ];
}''', '''                  @[@"path", @"query"]),
        WQMCPTool(@"wq_clean_caches",
                  @"Clear one app's Library/Caches and tmp folders (the same cleaning as WQ Files' Clean App Caches). Needs Settings → Allow Shortcuts to Change Files and Allow Deleting; refused otherwise. Destructive.",
                  @{@"bundleId": WQMCPStringProperty(@"Bundle id of the app or extension, e.g. com.apple.SleepLockScreen")},
                  @[@"bundleId"]),
        WQMCPTool(@"wq_clean_all_caches",
                  @"Clear Library/Caches and tmp for every app and extension (WQ Files' Clean All App Caches; Excluded Apps are skipped and WQ Files itself is never cleaned). Needs Settings → Allow Shortcuts to Change Files and Allow Deleting; refused otherwise. Destructive; can take minutes.",
                  @{}, nil),
    ];
}''', 'tools')

rep('''    if ([name isEqualToString:@"wq_search"]) return [self toolSearch:arguments];
    return WQMCPToolError([NSString stringWithFormat:@"Unknown tool: %@", name]);''', '''    if ([name isEqualToString:@"wq_search"]) return [self toolSearch:arguments];
    if ([name isEqualToString:@"wq_clean_caches"]) return [self toolCleanCaches:arguments];
    if ([name isEqualToString:@"wq_clean_all_caches"]) return [self toolCleanAllCaches];
    return WQMCPToolError([NSString stringWithFormat:@"Unknown tool: %@", name]);''', 'dispatch')

rep('''    return WQMCPToolText(@{@"path": path, @"query": query, @"count": @(results.count),
                           @"truncated": @(truncated), @"results": results}, NO);
}''', '''    return WQMCPToolText(@{@"path": path, @"query": query, @"count": @(results.count),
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
}''', 'methods')

rep('''    out[@"appGroup"] = wq_app_group() ?: @"";
    out[@"readOnly"] = @YES;
    out[@"toolCount"] = @(WQMCPToolList().count);''', '''    out[@"appGroup"] = wq_app_group() ?: @"";
    out[@"toolsCanClean"] = @(wq_shortcuts_may_change() && wq_deleting_allowed());
    out[@"toolCount"] = @(WQMCPToolList().count);''', 'status')

p.write_text(s, encoding='utf-8')
print('patched WQMCPServer.m')
