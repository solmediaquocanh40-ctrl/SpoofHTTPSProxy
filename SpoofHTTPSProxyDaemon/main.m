#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Security.h>
#import <sys/socket.h>
#import <sys/wait.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <fcntl.h>
#import <signal.h>
#import <spawn.h>
#import <dlfcn.h>

extern char **environ;

#define DAEMON_VERSION @"1.0.1"
#define PROXY_PORT 8899
#define ROOTLESS_PREFS_PATH @"/var/jb/var/mobile/Library/Preferences/com.vn.spoofhttpsproxy.plist"
#define CERT_STORAGE_DIR @"/var/jb/var/mobile/Library/Preferences/SpoofHTTPSProxyCerts"
#define ROOT_CA_PEM_PATH @"/var/jb/var/mobile/Library/Preferences/SpoofHTTPSProxyCerts/SpoofRootCA.pem"
#define ROOT_CA_KEY_PATH @"/var/jb/var/mobile/Library/Preferences/SpoofHTTPSProxyCerts/SpoofRootCA.key"
#define MOBILECONFIG_PATH @"/var/jb/var/mobile/Library/Preferences/SpoofHTTPSProxyCerts/SpoofRootCA.mobileconfig"
#define DAEMON_LOG_PATH @"/var/jb/var/mobile/Library/Preferences/com.vn.spoofhttpsproxy.log"

#define NOTIFY_RELOAD_PREFS CFSTR("com.vn.spoofhttpsproxy.reload")
#define NOTIFY_REGEN_CA CFSTR("com.vn.spoofhttpsproxy.regenca")

static BOOL gProxyEnabled = NO;
static NSString *gTargetVersion = @"18.3";
static NSString *gTargetBuild = @"22D63";
static NSString *gTargetDarwin = @"24.3.0";
static NSString *gTargetCFNet = @"3826.400.120";
static NSString *gRealOSVer = @"16.3.1";
static NSString *gRealBuildVer = @"20D67";
static NSArray<NSString *> *gInterceptDomains = nil;
static BOOL gMitmAllDomains = NO;

static dispatch_queue_t gLogQueue = nil;
static NSMutableDictionary<NSString *, NSString *> *gHostCertCache = nil;
static NSLock *gCertLock = nil;

// Dynamic OpenSSL bindings
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_method_st SSL_METHOD;

static void *gLibSSL = NULL;
static void *gLibCrypto = NULL;

static int (*fn_OPENSSL_init_ssl)(uint64_t opts, const void *settings) = NULL;
static const SSL_METHOD *(*fn_TLS_server_method)(void) = NULL;
static const SSL_METHOD *(*fn_TLS_client_method)(void) = NULL;
static SSL_CTX *(*fn_SSL_CTX_new)(const SSL_METHOD *meth) = NULL;
static void (*fn_SSL_CTX_free)(SSL_CTX *ctx) = NULL;
static int (*fn_SSL_CTX_use_certificate_file)(SSL_CTX *ctx, const char *file, int type) = NULL;
static int (*fn_SSL_CTX_use_PrivateKey_file)(SSL_CTX *ctx, const char *file, int type) = NULL;
static long (*fn_SSL_CTX_ctrl)(SSL_CTX *ctx, int cmd, long larg, void *parg) = NULL;
static SSL *(*fn_SSL_new)(SSL_CTX *ctx) = NULL;
static void (*fn_SSL_free)(SSL *ssl) = NULL;
static int (*fn_SSL_set_fd)(SSL *s, int fd) = NULL;
static long (*fn_SSL_ctrl)(SSL *ssl, int cmd, long larg, void *parg) = NULL;
static int (*fn_SSL_accept)(SSL *ssl) = NULL;
static int (*fn_SSL_connect)(SSL *ssl) = NULL;
static int (*fn_SSL_read)(SSL *ssl, void *buf, int num) = NULL;
static int (*fn_SSL_write)(SSL *ssl, const void *buf, int num) = NULL;
static int (*fn_SSL_shutdown)(SSL *s) = NULL;

#define SSL_FILETYPE_PEM 1
#define SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define TLSEXT_NAMETYPE_host_name 0
#define SSL_CTRL_MODE 33
#define SSL_MODE_AUTO_RETRY 0x00000004L

static BOOL LoadOpenSSLLibraries(void) {
    if (fn_SSL_new != NULL) return YES;

    NSArray *sslPaths = @[
        @"/var/jb/usr/lib/libssl.3.dylib",
        @"/var/jb/usr/lib/libssl.1.1.dylib",
        @"/var/jb/usr/lib/libssl.dylib",
        @"/usr/lib/libssl.3.dylib",
        @"/usr/lib/libssl.dylib"
    ];
    NSArray *cryptoPaths = @[
        @"/var/jb/usr/lib/libcrypto.3.dylib",
        @"/var/jb/usr/lib/libcrypto.1.1.dylib",
        @"/var/jb/usr/lib/libcrypto.dylib",
        @"/usr/lib/libcrypto.3.dylib",
        @"/usr/lib/libcrypto.dylib"
    ];

    for (NSString *p in cryptoPaths) {
        gLibCrypto = dlopen([p UTF8String], RTLD_NOW | RTLD_GLOBAL);
        if (gLibCrypto) break;
    }
    for (NSString *p in sslPaths) {
        gLibSSL = dlopen([p UTF8String], RTLD_NOW | RTLD_GLOBAL);
        if (gLibSSL) break;
    }
    if (!gLibSSL) return NO;

    fn_OPENSSL_init_ssl = dlsym(gLibSSL, "OPENSSL_init_ssl");
    fn_TLS_server_method = dlsym(gLibSSL, "TLS_server_method");
    fn_TLS_client_method = dlsym(gLibSSL, "TLS_client_method");
    fn_SSL_CTX_new = dlsym(gLibSSL, "SSL_CTX_new");
    fn_SSL_CTX_free = dlsym(gLibSSL, "SSL_CTX_free");
    fn_SSL_CTX_use_certificate_file = dlsym(gLibSSL, "SSL_CTX_use_certificate_file");
    fn_SSL_CTX_use_PrivateKey_file = dlsym(gLibSSL, "SSL_CTX_use_PrivateKey_file");
    fn_SSL_CTX_ctrl = dlsym(gLibSSL, "SSL_CTX_ctrl");
    fn_SSL_new = dlsym(gLibSSL, "SSL_new");
    fn_SSL_free = dlsym(gLibSSL, "SSL_free");
    fn_SSL_set_fd = dlsym(gLibSSL, "SSL_set_fd");
    fn_SSL_ctrl = dlsym(gLibSSL, "SSL_ctrl");
    fn_SSL_accept = dlsym(gLibSSL, "SSL_accept");
    fn_SSL_connect = dlsym(gLibSSL, "SSL_connect");
    fn_SSL_read = dlsym(gLibSSL, "SSL_read");
    fn_SSL_write = dlsym(gLibSSL, "SSL_write");
    fn_SSL_shutdown = dlsym(gLibSSL, "SSL_shutdown");

    if (fn_OPENSSL_init_ssl) {
        fn_OPENSSL_init_ssl(0, NULL);
    }
    return (fn_TLS_server_method && fn_TLS_client_method && fn_SSL_CTX_new && fn_SSL_new && fn_SSL_read && fn_SSL_write);
}

static NSString *FindOpenSSLBinary(void) {
    NSArray *bins = @[
        @"/var/jb/usr/bin/openssl",
        @"/usr/bin/openssl"
    ];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *b in bins) {
        if ([fm isExecutableFileAtPath:b]) return b;
    }
    return nil;
}

static void WriteProxyLog(NSString *msg) {
    if (!gLogQueue) return;
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    [fmt setDateFormat:@"HH:mm:ss.SSS"];
    NSString *ts = [fmt stringFromDate:[NSDate date]];
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", ts, msg];

    dispatch_async(gLogQueue, ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) return;
        if (![fm fileExistsAtPath:DAEMON_LOG_PATH]) {
            [data writeToFile:DAEMON_LOG_PATH atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:DAEMON_LOG_PATH];
            if (fh) {
                [fh seekToEndOfFile];
                [fh writeData:data];
                [fh closeFile];
            }
        }
    });
}

static NSDictionary *VersionProfileMap(void) {
    return @{
        @"17.3":   @{@"build": @"21D50",   @"darwin": @"23.3.0", @"cfnet": @"1492.0.1"},
        @"17.5":   @{@"build": @"21F79",   @"darwin": @"23.5.0", @"cfnet": @"1496.0.7"},
        @"17.7":   @{@"build": @"21H16",   @"darwin": @"23.6.0", @"cfnet": @"1498.700.2"},
        @"18.0":   @{@"build": @"22A3354", @"darwin": @"24.0.0", @"cfnet": @"1568.100.1"},
        @"18.1":   @{@"build": @"22B83",   @"darwin": @"24.1.0", @"cfnet": @"1568.200.51"},
        @"18.2":   @{@"build": @"22C152",  @"darwin": @"24.2.0", @"cfnet": @"1568.300.101"},
        @"18.3":   @{@"build": @"22D63",   @"darwin": @"24.3.0", @"cfnet": @"3826.400.120"}
    };
}

// Dùng posix_spawn thay cho NSTask (vốn không có trong iOS SDK)
static int RunShellCommand(NSString *bin, NSArray<NSString *> *args) {
    if (!bin) return -1;
    NSUInteger count = args.count;
    char **argv = (char **)calloc(count + 2, sizeof(char *));
    if (!argv) return -1;

    argv[0] = strdup([bin UTF8String]);
    for (NSUInteger i = 0; i < count; i++) {
        argv[i + 1] = strdup([args[i] UTF8String]);
    }
    argv[count + 1] = NULL;

    pid_t pid = 0;
    int status = -1;
    int spawnErr = posix_spawn(&pid, [bin UTF8String], NULL, NULL, argv, environ);
    if (spawnErr == 0) {
        waitpid(pid, &status, 0);
    } else {
        WriteProxyLog([NSString stringWithFormat:@"Loi posix_spawn %@: %d", bin, spawnErr]);
    }

    for (NSUInteger i = 0; i <= count; i++) {
        if (argv[i]) free(argv[i]);
    }
    free(argv);
    return status;
}

static void GenerateMobileConfigFromPEM(void) {
    NSString *pem = [NSString stringWithContentsOfFile:ROOT_CA_PEM_PATH encoding:NSUTF8StringEncoding error:nil];
    if (pem.length == 0) return;

    NSMutableString *b64 = [NSMutableString string];
    for (NSString *line in [pem componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        if ([line hasPrefix:@"-----"]) continue;
        [b64 appendString:[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]];
    }
    NSData *derData = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!derData) return;

    NSDictionary *certPayload = @{
        @"PayloadCertificateFileName": @"SpoofRootCA.cer",
        @"PayloadContent": derData,
        @"PayloadDescription": @"Chung chi goc cho SpoofHTTPSProxy Rewrite",
        @"PayloadDisplayName": @"SpoofHTTPSProxy Root CA",
        @"PayloadIdentifier": @"com.vn.spoofhttpsproxy.ca.cert",
        @"PayloadType": @"com.apple.security.root",
        @"PayloadUUID": [[NSUUID UUID] UUIDString],
        @"PayloadVersion": @1
    };

    NSDictionary *profile = @{
        @"PayloadContent": @[certPayload],
        @"PayloadDescription": @"Ho so cai dat chung chi Root CA cho SpoofHTTPSProxy",
        @"PayloadDisplayName": @"SpoofHTTPSProxy CA",
        @"PayloadIdentifier": @"com.vn.spoofhttpsproxy.profile",
        @"PayloadRemovalDisallowed": @NO,
        @"PayloadType": @"Configuration",
        @"PayloadUUID": [[NSUUID UUID] UUIDString],
        @"PayloadVersion": @1
    };

    NSData *plistData = [NSPropertyListSerialization dataWithPropertyList:profile format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    if (plistData) {
        [plistData writeToFile:MOBILECONFIG_PATH atomically:YES];
    }
}

static void EnsureRootCAExists(BOOL forceRegen) {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:CERT_STORAGE_DIR withIntermediateDirectories:YES attributes:nil error:nil];

    if (!forceRegen && [fm fileExistsAtPath:ROOT_CA_PEM_PATH] && [fm fileExistsAtPath:ROOT_CA_KEY_PATH]) {
        if (![fm fileExistsAtPath:MOBILECONFIG_PATH]) {
            GenerateMobileConfigFromPEM();
        }
        return;
    }

    NSString *opensslBin = FindOpenSSLBinary();
    if (!opensslBin) {
        WriteProxyLog(@"CANH BAO: Khong tim thay /var/jb/usr/bin/openssl de tao Root CA!");
        return;
    }

    [gCertLock lock];
    [gHostCertCache removeAllObjects];
    RunShellCommand(opensslBin, @[
        @"req", @"-x509", @"-new", @"-nodes", @"-newkey", @"rsa:2048",
        @"-keyout", ROOT_CA_KEY_PATH,
        @"-out", ROOT_CA_PEM_PATH,
        @"-sha256", @"-days", @"3650",
        @"-subj", @"/CN=SpoofHTTPSProxy Root CA/O=SpoofHTTPSProxy/C=VN"
    ]);
    GenerateMobileConfigFromPEM();
    [gCertLock unlock];

    WriteProxyLog(@"Da khoi tao Root CA & ho so .mobileconfig thanh cong.");
}

static BOOL EnsureLeafCertForHost(NSString *host, NSString **outCertPath, NSString **outKeyPath) {
    if (host.length == 0) return NO;
    NSString *safeHost = [[host componentsSeparatedByCharactersInSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"] invertedSet]] componentsJoinedByString:@"_"];
    NSString *certPath = [CERT_STORAGE_DIR stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.crt.pem", safeHost]];
    NSString *keyPath = [CERT_STORAGE_DIR stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.key.pem", safeHost]];

    [gCertLock lock];
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:certPath] && [fm fileExistsAtPath:keyPath]) {
        [gCertLock unlock];
        if (outCertPath) *outCertPath = certPath;
        if (outKeyPath) *outKeyPath = keyPath;
        return YES;
    }

    NSString *opensslBin = FindOpenSSLBinary();
    if (!opensslBin) {
        [gCertLock unlock];
        return NO;
    }

    NSString *csrPath = [CERT_STORAGE_DIR stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.csr", safeHost]];
    NSString *extPath = [CERT_STORAGE_DIR stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.ext", safeHost]];
    NSString *extContent = [NSString stringWithFormat:@"authorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\nkeyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment\nsubjectAltName = @alt_names\n[alt_names]\nDNS.1 = %@\n", host];
    [extContent writeToFile:extPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    RunShellCommand(opensslBin, @[
        @"req", @"-new", @"-nodes", @"-newkey", @"rsa:2048",
        @"-keyout", keyPath,
        @"-out", csrPath,
        @"-subj", [NSString stringWithFormat:@"/CN=%@/O=SpoofHTTPSProxy/C=VN", host]
    ]);

    RunShellCommand(opensslBin, @[
        @"x509", @"-req", @"-in", csrPath,
        @"-CA", ROOT_CA_PEM_PATH,
        @"-CAkey", ROOT_CA_KEY_PATH,
        @"-CAcreateserial",
        @"-out", certPath,
        @"-days", @"825",
        @"-sha256",
        @"-extfile", extPath
    ]);

    [fm removeItemAtPath:csrPath error:nil];
    [fm removeItemAtPath:extPath error:nil];

    BOOL ok = ([fm fileExistsAtPath:certPath] && [fm fileExistsAtPath:keyPath]);
    [gCertLock unlock];

    if (ok) {
        if (outCertPath) *outCertPath = certPath;
        if (outKeyPath) *outKeyPath = keyPath;
    }
    return ok;
}

// ============================================================================
// TỰ ĐỘNG CẤU HÌNH HTTP/HTTPS PROXY CHO WI-FI QUA SYSTEMCONFIGURATION (DLSYM)
// ============================================================================
typedef const struct __SCPreferences *SOS_SCPreferencesRef;
typedef const struct __SCNetworkSet *SOS_SCNetworkSetRef;
typedef const struct __SCNetworkService *SOS_SCNetworkServiceRef;
typedef const struct __SCNetworkInterface *SOS_SCNetworkInterfaceRef;
typedef const struct __SCNetworkProtocol *SOS_SCNetworkProtocolRef;

static void ApplySystemWiFiProxy(BOOL enable) {
    void *scHandle = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
    if (!scHandle) {
        WriteProxyLog(@"Loi: Khong mo duoc SystemConfiguration.framework");
        return;
    }

    SOS_SCPreferencesRef (*fn_SCPreferencesCreate)(CFAllocatorRef, CFStringRef, CFStringRef) = dlsym(scHandle, "SCPreferencesCreate");
    Boolean (*fn_SCPreferencesLock)(SOS_SCPreferencesRef, Boolean) = dlsym(scHandle, "SCPreferencesLock");
    Boolean (*fn_SCPreferencesCommitChanges)(SOS_SCPreferencesRef) = dlsym(scHandle, "SCPreferencesCommitChanges");
    Boolean (*fn_SCPreferencesApplyChanges)(SOS_SCPreferencesRef) = dlsym(scHandle, "SCPreferencesApplyChanges");
    Boolean (*fn_SCPreferencesUnlock)(SOS_SCPreferencesRef) = dlsym(scHandle, "SCPreferencesUnlock");

    SOS_SCNetworkSetRef (*fn_SCNetworkSetCopyCurrent)(SOS_SCPreferencesRef) = dlsym(scHandle, "SCNetworkSetCopyCurrent");
    CFArrayRef (*fn_SCNetworkSetCopyServices)(SOS_SCNetworkSetRef) = dlsym(scHandle, "SCNetworkSetCopyServices");
    SOS_SCNetworkInterfaceRef (*fn_SCNetworkServiceGetInterface)(SOS_SCNetworkServiceRef) = dlsym(scHandle, "SCNetworkServiceGetInterface");
    CFStringRef (*fn_SCNetworkInterfaceGetInterfaceType)(SOS_SCNetworkInterfaceRef) = dlsym(scHandle, "SCNetworkInterfaceGetInterfaceType");
    SOS_SCNetworkProtocolRef (*fn_SCNetworkServiceCopyProtocol)(SOS_SCNetworkServiceRef, CFStringRef) = dlsym(scHandle, "SCNetworkServiceCopyProtocol");
    Boolean (*fn_SCNetworkProtocolSetConfiguration)(SOS_SCNetworkProtocolRef, CFDictionaryRef) = dlsym(scHandle, "SCNetworkProtocolSetConfiguration");

    CFStringRef *symIEEE80211 = (CFStringRef *)dlsym(scHandle, "kSCNetworkInterfaceTypeIEEE80211");
    CFStringRef *symProtoProxies = (CFStringRef *)dlsym(scHandle, "kSCNetworkProtocolTypeProxies");

    if (!fn_SCPreferencesCreate || !fn_SCPreferencesLock || !fn_SCNetworkSetCopyCurrent ||
        !fn_SCNetworkSetCopyServices || !fn_SCNetworkServiceGetInterface || !fn_SCNetworkInterfaceGetInterfaceType ||
        !fn_SCNetworkServiceCopyProtocol || !fn_SCNetworkProtocolSetConfiguration) {
        WriteProxyLog(@"Loi: Thieu symbol trong SystemConfiguration.");
        return;
    }

    CFStringRef kWiFiType = (symIEEE80211 && *symIEEE80211) ? *symIEEE80211 : CFSTR("IEEE80211");
    CFStringRef kProxyProto = (symProtoProxies && *symProtoProxies) ? *symProtoProxies : CFSTR("Proxies");

    SOS_SCPreferencesRef prefs = fn_SCPreferencesCreate(kCFAllocatorDefault, CFSTR("SpoofHTTPSProxy"), NULL);
    if (!prefs) {
        WriteProxyLog(@"Loi: SCPreferencesCreate tra ve NULL.");
        return;
    }

    if (!fn_SCPreferencesLock(prefs, true)) {
        CFRelease(prefs);
        WriteProxyLog(@"Loi: Khong khoa duoc SCPreferences.");
        return;
    }

    SOS_SCNetworkSetRef currentSet = fn_SCNetworkSetCopyCurrent(prefs);
    if (currentSet) {
        CFArrayRef services = fn_SCNetworkSetCopyServices(currentSet);
        if (services) {
            CFIndex count = CFArrayGetCount(services);
            for (CFIndex i = 0; i < count; i++) {
                SOS_SCNetworkServiceRef service = (SOS_SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
                SOS_SCNetworkInterfaceRef iface = fn_SCNetworkServiceGetInterface(service);
                if (!iface) continue;
                CFStringRef ifType = fn_SCNetworkInterfaceGetInterfaceType(iface);
                if (ifType && CFEqual(ifType, kWiFiType)) {
                    SOS_SCNetworkProtocolRef proxyProto = fn_SCNetworkServiceCopyProtocol(service, kProxyProto);
                    if (proxyProto) {
                        NSMutableDictionary *dict = [NSMutableDictionary dictionary];
                        if (enable) {
                            dict[@"HTTPEnable"] = @1;
                            dict[@"HTTPProxy"] = @"127.0.0.1";
                            dict[@"HTTPPort"] = @(PROXY_PORT);
                            dict[@"HTTPSEnable"] = @1;
                            dict[@"HTTPSProxy"] = @"127.0.0.1";
                            dict[@"HTTPSPort"] = @(PROXY_PORT);
                        } else {
                            dict[@"HTTPEnable"] = @0;
                            dict[@"HTTPSEnable"] = @0;
                        }
                        fn_SCNetworkProtocolSetConfiguration(proxyProto, (__bridge CFDictionaryRef)dict);
                        CFRelease(proxyProto);
                    }
                }
            }
            CFRelease(services);
        }
        CFRelease(currentSet);
    }

    if (fn_SCPreferencesCommitChanges) fn_SCPreferencesCommitChanges(prefs);
    if (fn_SCPreferencesApplyChanges) fn_SCPreferencesApplyChanges(prefs);
    fn_SCPreferencesUnlock(prefs);
    CFRelease(prefs);

    WriteProxyLog(enable ? @"Da BAT Wi-Fi Proxy -> 127.0.0.1:8899" : @"Da TAT Wi-Fi Proxy (tra ve mac dinh)");
}

static void ReloadPreferencesAndApply(void) {
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:ROOTLESS_PREFS_PATH];
    NSDictionary *realSys = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    gRealOSVer = [realSys[@"ProductVersion"] copy] ?: @"16.3.1";
    gRealBuildVer = [realSys[@"ProductBuildVersion"] copy] ?: @"20D67";

    gProxyEnabled = [prefs[@"enabled"] boolValue];
    gMitmAllDomains = [prefs[@"mitmAll"] boolValue];

    NSString *ver = prefs[@"targetVersion"];
    gTargetVersion = ([ver isKindOfClass:[NSString class]] && ver.length > 0) ? [ver copy] : @"18.3";
    NSDictionary *prof = VersionProfileMap()[gTargetVersion];
    if (prof) {
        gTargetBuild = [prof[@"build"] copy];
        gTargetDarwin = [prof[@"darwin"] copy];
        gTargetCFNet = [prof[@"cfnet"] copy];
    } else {
        gTargetBuild = @"22D63";
        gTargetDarwin = @"24.3.0";
        gTargetCFNet = @"3826.400.120";
    }

    NSString *domainsStr = prefs[@"domains"];
    if (![domainsStr isKindOfClass:[NSString class]] || domainsStr.length == 0) {
        domainsStr = @"techcombank.com.vn,firebaseio.com,googleapis.com,app-measurement.com";
    }
    NSMutableArray *list = [NSMutableArray array];
    for (NSString *raw in [domainsStr componentsSeparatedByString:@","]) {
        NSString *trimmed = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0) [list addObject:[trimmed lowercaseString]];
    }
    gInterceptDomains = [list copy];

    ApplySystemWiFiProxy(gProxyEnabled);
}

static BOOL ShouldMitmHost(NSString *host) {
    if (!gProxyEnabled || host.length == 0) return NO;
    if (gMitmAllDomains) return YES;
    NSString *lower = [host lowercaseString];
    for (NSString *dom in gInterceptDomains) {
        if ([lower isEqualToString:dom] || [lower hasSuffix:[@"." stringByAppendingString:dom]]) {
            return YES;
        }
    }
    return NO;
}

// ============================================================================
// BỘ REWRITE PAYLOAD HTTP/HTTPS (HEADER + JSON BODY)
// ============================================================================
static NSData *RewritePayloadData(NSData *rawData, NSString *host, BOOL isRequest) {
    if (!rawData || rawData.length == 0) return rawData;

    NSRange headerEnd = [rawData rangeOfData:[@"

" dataUsingEncoding:NSUTF8StringEncoding] options:0 range:NSMakeRange(0, rawData.length)];
    if (headerEnd.location == NSNotFound) return rawData;

    NSData *headData = [rawData subdataWithRange:NSMakeRange(0, headerEnd.location)];
    NSData *bodyData = [rawData subdataWithRange:NSMakeRange(headerEnd.location + 4, rawData.length - (headerEnd.location + 4))];

    NSString *headStr = [[NSString alloc] initWithData:headData encoding:NSUTF8StringEncoding];
    if (!headStr) return rawData;

    NSString *realUnderscore = [gRealOSVer stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    NSString *targetUnderscore = [gTargetVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];

    NSMutableString *newHead = [headStr mutableCopy];
    BOOL modified = NO;

    if (isRequest) {
        NSRegularExpression *rxAE = [NSRegularExpression regularExpressionWithPattern:@"(?im)^Accept-Encoding:.*\r?$" options:0 error:nil];
        NSUInteger n = [rxAE replaceMatchesInString:newHead options:0 range:NSMakeRange(0, newHead.length) withTemplate:@"Accept-Encoding: identity"];
        if (n > 0) modified = YES;
    }

    if ([newHead containsString:gRealOSVer]) {
        [newHead replaceOccurrencesOfString:gRealOSVer withString:gTargetVersion options:0 range:NSMakeRange(0, newHead.length)];
        modified = YES;
    }
    if ([newHead containsString:realUnderscore]) {
        [newHead replaceOccurrencesOfString:realUnderscore withString:targetUnderscore options:0 range:NSMakeRange(0, newHead.length)];
        modified = YES;
    }
    if ([newHead containsString:gRealBuildVer]) {
        [newHead replaceOccurrencesOfString:gRealBuildVer withString:gTargetBuild options:0 range:NSMakeRange(0, newHead.length)];
        modified = YES;
    }

    NSRegularExpression *rxDarwin = [NSRegularExpression regularExpressionWithPattern:@"Darwin/2[0-3]\.[0-9]+(\.[0-9]+)?" options:0 error:nil];
    if ([rxDarwin replaceMatchesInString:newHead options:0 range:NSMakeRange(0, newHead.length) withTemplate:[NSString stringWithFormat:@"Darwin/%@", gTargetDarwin]] > 0) {
        modified = YES;
    }

    NSRegularExpression *rxCFNet = [NSRegularExpression regularExpressionWithPattern:@"CFNetwork/1[2-4][0-9]{2}(\.[0-9]+)*" options:0 error:nil];
    if ([rxCFNet replaceMatchesInString:newHead options:0 range:NSMakeRange(0, newHead.length) withTemplate:[NSString stringWithFormat:@"CFNetwork/%@", gTargetCFNet]] > 0) {
        modified = YES;
    }

    NSData *finalBody = bodyData;
    NSString *bodyStr = [[NSString alloc] initWithData:bodyData encoding:NSUTF8StringEncoding];
    if (bodyStr.length > 0) {
        NSMutableString *newBody = [bodyStr mutableCopy];
        BOOL bodyChanged = NO;

        if ([newBody containsString:gRealOSVer]) {
            [newBody replaceOccurrencesOfString:gRealOSVer withString:gTargetVersion options:0 range:NSMakeRange(0, newBody.length)];
            bodyChanged = YES;
        }
        if ([newBody containsString:realUnderscore]) {
            [newBody replaceOccurrencesOfString:realUnderscore withString:targetUnderscore options:0 range:NSMakeRange(0, newBody.length)];
            bodyChanged = YES;
        }
        if ([newBody containsString:gRealBuildVer]) {
            [newBody replaceOccurrencesOfString:gRealBuildVer withString:gTargetBuild options:0 range:NSMakeRange(0, newBody.length)];
            bodyChanged = YES;
        }

        if (!isRequest && [newBody containsString:@"17.3"]) {
            [newBody replaceOccurrencesOfString:@"17.3" withString:@"15.0" options:0 range:NSMakeRange(0, newBody.length)];
            bodyChanged = YES;
        }

        if (bodyChanged) {
            finalBody = [newBody dataUsingEncoding:NSUTF8StringEncoding];
            modified = YES;
            NSRegularExpression *rxCL = [NSRegularExpression regularExpressionWithPattern:@"(?im)^Content-Length:\s*[0-9]+\r?$" options:0 error:nil];
            [rxCL replaceMatchesInString:newHead options:0 range:NSMakeRange(0, newHead.length) withTemplate:[NSString stringWithFormat:@"Content-Length: %lu", (unsigned long)finalBody.length]];
        }
    }

    if (modified) {
        WriteProxyLog([NSString stringWithFormat:@"[REWRITE %@] Host: %@ -> Da doi sang iOS %@", isRequest ? @"REQ" : @"RES", host, gTargetVersion]);
    }

    NSMutableData *result = [NSMutableData data];
    [result appendData:[newHead dataUsingEncoding:NSUTF8StringEncoding]];
    [result appendData:[@"

" dataUsingEncoding:NSUTF8StringEncoding]];
    [result appendData:finalBody];
    return result;
}

// ============================================================================
// XỬ LÝ KẾT NỐI TCP / HTTP / HTTPS CONNECT + CỔNG TẢI CHỨNG CHỈ CA
// ============================================================================
static int ConnectToRemoteHost(NSString *host, int port) {
    CFHostRef cfHost = CFHostCreateWithName(kCFAllocatorDefault, (__bridge CFStringRef)host);
    if (!cfHost) return -1;
    Boolean resolved = CFHostStartInfoResolution(cfHost, kCFHostAddresses, NULL);
    int sock = -1;
    if (resolved) {
        CFArrayRef addrs = CFHostGetAddressing(cfHost, &resolved);
        if (addrs && CFArrayGetCount(addrs) > 0) {
            NSData *addrData = (__bridge NSData *)CFArrayGetValueAtIndex(addrs, 0);
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            memcpy(&ss, addrData.bytes, MIN(addrData.length, sizeof(ss)));
            if (ss.ss_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
                sin->sin_port = htons(port);
                sock = socket(AF_INET, SOCK_STREAM, 0);
                if (sock >= 0 && connect(sock, (struct sockaddr *)sin, sizeof(*sin)) < 0) {
                    close(sock);
                    sock = -1;
                }
            } else if (ss.ss_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
                sin6->sin6_port = htons(port);
                sock = socket(AF_INET6, SOCK_STREAM, 0);
                if (sock >= 0 && connect(sock, (struct sockaddr *)sin6, sizeof(*sin6)) < 0) {
                    close(sock);
                    sock = -1;
                }
            }
        }
    }
    CFRelease(cfHost);
    return sock;
}

static void TunnelRawSockets(int clientFD, int serverFD) {
    fd_set fds;
    int maxFD = MAX(clientFD, serverFD) + 1;
    uint8_t buf[16384];
    while (1) {
        FD_ZERO(&fds);
        FD_SET(clientFD, &fds);
        FD_SET(serverFD, &fds);
        if (select(maxFD, &fds, NULL, NULL, NULL) <= 0) break;
        if (FD_ISSET(clientFD, &fds)) {
            ssize_t n = recv(clientFD, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (send(serverFD, buf, n, 0) <= 0) break;
        }
        if (FD_ISSET(serverFD, &fds)) {
            ssize_t n = recv(serverFD, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (send(clientFD, buf, n, 0) <= 0) break;
        }
    }
}

static void HandleMITMTLS(int clientFD, NSString *host, int port) {
    NSString *leafCert = nil;
    NSString *leafKey = nil;
    if (!LoadOpenSSLLibraries() || !EnsureLeafCertForHost(host, &leafCert, &leafKey)) {
        int sfd = ConnectToRemoteHost(host, port);
        if (sfd >= 0) {
            TunnelRawSockets(clientFD, sfd);
            close(sfd);
        }
        return;
    }

    int serverFD = ConnectToRemoteHost(host, port);
    if (serverFD < 0) return;

    SSL_CTX *srvCtx = fn_SSL_CTX_new(fn_TLS_server_method());
    SSL_CTX *cliCtx = fn_SSL_CTX_new(fn_TLS_client_method());
    if (!srvCtx || !cliCtx) {
        if (srvCtx) fn_SSL_CTX_free(srvCtx);
        if (cliCtx) fn_SSL_CTX_free(cliCtx);
        close(serverFD);
        return;
    }

    if (fn_SSL_CTX_ctrl) {
        fn_SSL_CTX_ctrl(srvCtx, SSL_CTRL_MODE, SSL_MODE_AUTO_RETRY, NULL);
        fn_SSL_CTX_ctrl(cliCtx, SSL_CTRL_MODE, SSL_MODE_AUTO_RETRY, NULL);
    }

    if (fn_SSL_CTX_use_certificate_file(srvCtx, [leafCert UTF8String], SSL_FILETYPE_PEM) <= 0 ||
        fn_SSL_CTX_use_PrivateKey_file(srvCtx, [leafKey UTF8String], SSL_FILETYPE_PEM) <= 0) {
        fn_SSL_CTX_free(srvCtx);
        fn_SSL_CTX_free(cliCtx);
        close(serverFD);
        return;
    }

    SSL *clientSSL = fn_SSL_new(srvCtx);
    SSL *serverSSL = fn_SSL_new(cliCtx);
    fn_SSL_set_fd(clientSSL, clientFD);
    fn_SSL_set_fd(serverSSL, serverFD);

    if (fn_SSL_ctrl) {
        fn_SSL_ctrl(serverSSL, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, (void *)[host UTF8String]);
    }

    if (fn_SSL_accept(clientSSL) <= 0) {
        WriteProxyLog([NSString stringWithFormat:@"[TLS REJECT] Host %@ tu choi chung chi CA (co the do SSL Pinning)", host]);
        fn_SSL_free(clientSSL);
        fn_SSL_free(serverSSL);
        fn_SSL_CTX_free(srvCtx);
        fn_SSL_CTX_free(cliCtx);
        close(serverFD);
        return;
    }

    if (fn_SSL_connect(serverSSL) <= 0) {
        fn_SSL_free(clientSSL);
        fn_SSL_free(serverSSL);
        fn_SSL_CTX_free(srvCtx);
        fn_SSL_CTX_free(cliCtx);
        close(serverFD);
        return;
    }

    WriteProxyLog([NSString stringWithFormat:@"[MITM OK] Dang giai ma & loc goi tin cho %@", host]);

    fd_set fds;
    int maxFD = MAX(clientFD, serverFD) + 1;
    uint8_t buf[32768];
    while (1) {
        FD_ZERO(&fds);
        FD_SET(clientFD, &fds);
        FD_SET(serverFD, &fds);
        if (select(maxFD, &fds, NULL, NULL, NULL) <= 0) break;

        if (FD_ISSET(clientFD, &fds)) {
            int n = fn_SSL_read(clientSSL, buf, sizeof(buf));
            if (n <= 0) break;
            NSData *rewritten = RewritePayloadData([NSData dataWithBytes:buf length:n], host, YES);
            if (fn_SSL_write(serverSSL, rewritten.bytes, (int)rewritten.length) <= 0) break;
        }
        if (FD_ISSET(serverFD, &fds)) {
            int n = fn_SSL_read(serverSSL, buf, sizeof(buf));
            if (n <= 0) break;
            NSData *rewritten = RewritePayloadData([NSData dataWithBytes:buf length:n], host, NO);
            if (fn_SSL_write(clientSSL, rewritten.bytes, (int)rewritten.length) <= 0) break;
        }
    }

    if (fn_SSL_shutdown) {
        fn_SSL_shutdown(clientSSL);
        fn_SSL_shutdown(serverSSL);
    }
    fn_SSL_free(clientSSL);
    fn_SSL_free(serverSSL);
    fn_SSL_CTX_free(srvCtx);
    fn_SSL_CTX_free(cliCtx);
    close(serverFD);
}

static void HandleClientConnection(int clientFD) {
    char headerBuf[8192];
    ssize_t n = recv(clientFD, headerBuf, sizeof(headerBuf) - 1, 0);
    if (n <= 0) {
        close(clientFD);
        return;
    }
    headerBuf[n] = ' ';
    NSString *reqStr = [NSString stringWithUTF8String:headerBuf];
    NSArray<NSString *> *lines = [reqStr componentsSeparatedByString:@"
"];
    NSString *firstLine = lines.firstObject ?: @"";

    if ([firstLine hasPrefix:@"GET /ca"]) {
        EnsureRootCAExists(NO);
        NSData *cfgData = [NSData dataWithContentsOfFile:MOBILECONFIG_PATH];
        if (cfgData.length > 0) {
            NSString *respHead = [NSString stringWithFormat:
                @"HTTP/1.1 200 OK
"
                @"Content-Type: application/x-apple-aspen-config
"
                @"Content-Disposition: attachment; filename="SpoofRootCA.mobileconfig"
"
                @"Content-Length: %lu
"
                @"Connection: close

", (unsigned long)cfgData.length];
            send(clientFD, [respHead UTF8String], strlen([respHead UTF8String]), 0);
            send(clientFD, cfgData.bytes, cfgData.length, 0);
        }
        close(clientFD);
        return;
    }

    if ([firstLine hasPrefix:@"CONNECT "]) {
        NSArray<NSString *> *parts = [firstLine componentsSeparatedByString:@" "];
        if (parts.count >= 2) {
            NSArray<NSString *> *hp = [parts[1] componentsSeparatedByString:@":"];
            NSString *host = hp.firstObject;
            int port = (hp.count >= 2) ? [hp[1] intValue] : 443;

            const char *okResp = "HTTP/1.1 200 Connection Established

";
            send(clientFD, okResp, strlen(okResp), 0);

            if (ShouldMitmHost(host)) {
                HandleMITMTLS(clientFD, host, port);
            } else {
                int sfd = ConnectToRemoteHost(host, port);
                if (sfd >= 0) {
                    TunnelRawSockets(clientFD, sfd);
                    close(sfd);
                }
            }
        }
        close(clientFD);
        return;
    }

    NSString *hostHeader = nil;
    for (NSString *line in lines) {
        if ([[line lowercaseString] hasPrefix:@"host:"]) {
            hostHeader = [[line substringFromIndex:5] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            break;
        }
    }
    if (hostHeader.length > 0) {
        NSArray<NSString *> *hp = [hostHeader componentsSeparatedByString:@":"];
        NSString *host = hp.firstObject;
        int port = (hp.count >= 2) ? [hp[1] intValue] : 80;
        int sfd = ConnectToRemoteHost(host, port);
        if (sfd >= 0) {
            NSData *rawReq = [NSData dataWithBytes:headerBuf length:n];
            NSData *outReq = ShouldMitmHost(host) ? RewritePayloadData(rawReq, host, YES) : rawReq;
            send(sfd, outReq.bytes, outReq.length, 0);
            TunnelRawSockets(clientFD, sfd);
            close(sfd);
        }
    }
    close(clientFD);
}

static void DarwinNotifyCallback(CFNotificationCenterRef center, void *observer, CFStringRef name, const void *object, CFDictionaryRef userInfo) {
    if (!name) return;
    if (CFStringCompare(name, NOTIFY_RELOAD_PREFS, 0) == kCFCompareEqualTo) {
        ReloadPreferencesAndApply();
    } else if (CFStringCompare(name, NOTIFY_REGEN_CA, 0) == kCFCompareEqualTo) {
        EnsureRootCAExists(YES);
    }
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        gLogQueue = dispatch_queue_create("com.vn.spoofhttpsproxy.log", DISPATCH_QUEUE_SERIAL);
        gHostCertCache = [NSMutableDictionary dictionary];
        gCertLock = [[NSLock alloc] init];

        WriteProxyLog([NSString stringWithFormat:@"Khoi dong spoofhttpsproxyd v%@ tren cong 127.0.0.1:%d", DAEMON_VERSION, PROXY_PORT]);
        EnsureRootCAExists(NO);
        ReloadPreferencesAndApply();

        CFNotificationCenterRef darwin = CFNotificationCenterGetDarwinNotifyCenter();
        CFNotificationCenterAddObserver(darwin, NULL, DarwinNotifyCallback, NOTIFY_RELOAD_PREFS, NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
        CFNotificationCenterAddObserver(darwin, NULL, DarwinNotifyCallback, NOTIFY_REGEN_CA, NULL, CFNotificationSuspensionBehaviorDeliverImmediately);

        int listenFD = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1;
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(PROXY_PORT);

        if (bind(listenFD, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            WriteProxyLog(@"Loi bind cong 8899!");
            return 1;
        }
        listen(listenFD, 128);

        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            while (1) {
                struct sockaddr_in cliAddr;
                socklen_t cliLen = sizeof(cliAddr);
                int cliFD = accept(listenFD, (struct sockaddr *)&cliAddr, &cliLen);
                if (cliFD >= 0) {
                    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                        HandleClientConnection(cliFD);
                    });
                }
            }
        });

        [[NSRunLoop currentRunLoop] run];
    }
    return 0;
}
