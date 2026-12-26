import pathlib, sys

p = pathlib.Path('WQMCPServer.m')
s = p.read_text(encoding='utf-8')

def rep(old, new, label):
    global s
    if old not in s:
        sys.exit('anchor not found: ' + label)
    s = s.replace(old, new, 1)

rep('#import <AVFoundation/AVFoundation.h>\n',
    '#import <AVFoundation/AVFoundation.h>\n#import <mach/mach.h>\n', 'mach_import')

rep('''        WQMCPTool(@"wq_clean_all_caches",
                  @"Clear Library/Caches and tmp for every app and extension (WQ Files' Clean All App Caches; Excluded Apps are skipped and WQ Files itself is never cleaned). Needs Settings → Allow Shortcuts to Change Files and Allow Deleting; refused otherwise. Destructive; can take minutes.",
                  @{}, nil),
    ];
}''', '''        WQMCPTool(@"wq_clean_all_caches",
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
}''', 'tools')

rep('''    if ([name isEqualToString:@"wq_clean_all_caches"]) return [self toolCleanAllCaches];
    return WQMCPToolError([NSString stringWithFormat:@"Unknown tool: %@", name]);''',
    '''    if ([name isEqualToString:@"wq_clean_all_caches"]) return [self toolCleanAllCaches];
    if ([name isEqualToString:@"wq_system_info"]) return [self toolSystemInfo];
    if ([name isEqualToString:@"wq_cache_estimate"]) return [self toolCacheEstimate:arguments];
    return WQMCPToolError([NSString stringWithFormat:@"Unknown tool: %@", name]);''', 'dispatch')

rep('''- (NSDictionary *)toolCleanAllCaches
{
    WQShortcutResult *result = wq_shortcut_clean_all_caches();
    if (!result.ok) return WQMCPToolError(result.message ?: @"Cleaning failed");
    return WQMCPToolText(@{@"bytesFreed": @(result.bytes)}, NO);
}''', '''- (NSDictionary *)toolCleanAllCaches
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
}''', 'methods')

p.write_text(s, encoding='utf-8')
print('patched WQMCPServer.m with system_info & cache_estimate')
